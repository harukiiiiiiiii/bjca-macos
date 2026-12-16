"""
Haitai HaiKey native HID driver for macOS.

Implements the 65-byte HID frame protocol and ISO7816 APDU layer of the
Haitai HaiKey USB token (VID 0x5448, PID 0x0003), allowing bjca_service to
list devices, verify PIN, read certificates and compute SM2 signatures on
macOS without the proprietary Windows SKF stack.

Protocol (reverse-engineered from the Windows GEC20066.dll and verified on
real hardware):

TX frame (65 bytes)
    [0]      0x00                      # report id
    [1]      0xA1                      # command marker
    [2..3]   BE16(len(APDU))
    [4..]    APDU bytes
    [..64]   0x00 padding

RX frame (65 bytes)
    [0]      0x00
    [1]      0x00
    [2..3]   BE16(L)                   # L = len(data) + 2 (SW) + 1 (checksum)
    [4 .. 4+L-3]  data                 # last 2 bytes = SW1 SW2
    [4+L-2]  checksum                  # XOR over response[1 .. 4+L-2] == 0

Device mapping discovered on the sample token:
    DF 0x6F04 (certificates / SM2 containers)
      EF 0x7F30  container key file (SM2 sign target for container #0)
      EF 0x7F50  SM2 signing certificate (KU: Digital Signature)
      EF 0x7F80  SM2 encryption certificate (KU: Key Encipherment / Key Agreement)
    DF 0x6F00 (device info EF 0x8F00/0x8F01)
    DFs 0x6F02/0x6F03/0x6F08/0x6F10/0x6F11/0x6F12/0x6F13 also present

PIN block (verified): the 6-byte PIN data is derived from the ASCII PIN with
an iterative MD5 + BCD-filter pass:
    data = PIN
    loop:
        h = MD5(data)
        collect bytes b of h[:16] where (b & 0x0f) <= 9 and (b & 0xf0) <= 0x90
        if >= 6 collected -> output first 6 bytes, done
        else -> data = h[:16], continue
Example: "123456" -> MD5 → 394959565788.

Signatures: SM2 sign APDU  E0 03 <keyID hi><lo> <len> <hash32>
    returns R||S (64 bytes, raw, not DER) with SW 9000. The device consumes
    the 32-byte hash directly (does NOT re-hash with SM3).
"""

from __future__ import annotations

import hashlib
import logging
import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

try:
    import hid  # type: ignore
    HAS_HID = True
except ImportError:
    hid = None
    HAS_HID = False


# ---------------------------------------------------------------------------
# Constants (from hardware probe / GEC20066.dll reverse engineering)
# ---------------------------------------------------------------------------

HAITAI_VENDOR_ID = 0x5448
HAITAI_PRODUCT_IDS = {
    0x0003: "HaiKey",
}

REPORT_SIZE = 65
RX_HEADER_LEN = 4
READ_TIMEOUT_MS = 3000
SW_OK = 0x9000
SW_RETRY_MASK = 0xFFF0
SW_WRONG_PIN_PREFIX = 0x63C0     # 63 Cn = wrong PIN, n tries left

# ISO7816 APDUs used by this token (see GEC00001.dll HYC_* templates)
APDU_SELECT_MF = bytes.fromhex("00 A4 00 00 02 3F 00".replace(" ", ""))
APDU_GET_CHALLENGE_8 = bytes.fromhex("00 84 00 00 08".replace(" ", ""))

# Device-side FIDs (verified on the sample token)
DF_CERT = 0x6F04
DF_INFO = 0x6F00
EF_CONTAINER_0 = 0x7F30
EF_CERT_SIGN = 0x7F50
EF_CERT_ENC = 0x7F80

# Standard HaiTai SW codes seen in GEC20066.dll
HaitaiError = RuntimeError


# ---------------------------------------------------------------------------
# PIN block derivation (HYC_VerifyPin / 0x10001058, MD5 + BCD filter)
# ---------------------------------------------------------------------------

def haitai_pin_block(pin: str) -> bytes:
    """Derive the 6-byte PIN block used by VERIFY on HaiKey.

    See docstring: iterate MD5, keep bytes where both nibbles <= 9, take the
    first six. Verified against real device (e.g. "123456" -> 394959565788).
    """
    def is_bcd(b: int) -> bool:
        return (b & 0x0F) <= 9 and (b & 0xF0) <= 0x90

    data = pin.encode("ascii")
    out = bytearray()
    for _ in range(64):
        h = hashlib.md5(data).digest()
        for b in h:
            if is_bcd(b) and len(out) < 6:
                out.append(b)
        if len(out) == 6:
            return bytes(out)
        data = h
    raise RuntimeError("PIN block derivation did not converge")


# ---------------------------------------------------------------------------
# Frame encode / decode
# ---------------------------------------------------------------------------

def _xor_bytes(bs: bytes) -> int:
    x = 0
    for b in bs:
        x ^= b
    return x


def build_tx_frame(apdu: bytes) -> bytes:
    if len(apdu) > REPORT_SIZE - 4:
        raise ValueError("APDU too long for one 65-byte frame")
    frame = bytearray(REPORT_SIZE)
    frame[0] = 0x00
    frame[1] = 0xA1
    frame[2] = (len(apdu) >> 8) & 0xFF
    frame[3] = len(apdu) & 0xFF
    frame[4:4 + len(apdu)] = apdu
    return bytes(frame)


def rx_total_length(first_report: bytes) -> int:
    """Total assembled response length (header + payload) from the first report."""
    L = (first_report[2] << 8) | first_report[3]
    return RX_HEADER_LEN + L


def parse_rx_frame(resp: bytes) -> Tuple[int, bytes]:
    """Parse an assembled response. Returns (SW, data).

    `resp` is the first 65-byte report, followed (for long responses) by the
    payload bytes of continuation reports with their leading report-id byte
    stripped.
    """
    if len(resp) < RX_HEADER_LEN + 3:
        raise RuntimeError(f"response too short ({len(resp)})")
    L = (resp[2] << 8) | resp[3]
    end = RX_HEADER_LEN + L
    if L < 3 or end > len(resp):
        raise RuntimeError(f"bad response length field {L} (have {len(resp)})")
    if _xor_bytes(resp[1:end]) != 0:
        raise RuntimeError("response checksum mismatch")
    body = bytes(resp[RX_HEADER_LEN:end - 1])   # data || SW1 SW2
    sw = (body[-2] << 8) | body[-1]
    return sw, body[:-2]


# ---------------------------------------------------------------------------
# Device
# ---------------------------------------------------------------------------

class HaitaiHID:
    """Haitai HaiKey (VID 0x5448, PID 0x0003) native HID token driver."""

    def __init__(self) -> None:
        self._dev: Optional[Any] = None
        self._info: Optional[Dict[str, Any]] = None
        self._path: Optional[bytes] = None
        self._selected_df: Optional[int] = None
        self._selected_ef: Optional[int] = None

    # -- lifecycle ---------------------------------------------------------

    def open(self) -> None:
        if not HAS_HID:
            raise RuntimeError("hidapi is not installed")
        if self._dev is not None:
            return
        dev = hid.device()
        dev.open(HAITAI_VENDOR_ID, next(iter(HAITAI_PRODUCT_IDS)))
        # hidapi on macOS: reports are read/written with report id byte 0
        self._dev = dev
        self._path = f"hid://{HAITAI_VENDOR_ID:04x}:{next(iter(HAITAI_PRODUCT_IDS)):04x}".encode()
        self._info = self.get_dev_info()

    def close(self) -> None:
        if self._dev is not None:
            try:
                self._dev.close()
            finally:
                self._dev = None
                self._info = None

    # -- discovery ---------------------------------------------------------

    @staticmethod
    def enumerate() -> List[Dict[str, Any]]:
        if not HAS_HID:
            return []
        out = []
        for dev in hid.enumerate():
            if dev.get("vendor_id") != HAITAI_VENDOR_ID:
                continue
            if dev.get("product_id") not in HAITAI_PRODUCT_IDS:
                continue
            out.append({
                "transport": "hid",
                "vendor": "Haitai",
                "product": HAITAI_PRODUCT_IDS[dev["product_id"]],
                "device_type": "HAITAI_HAIKEY_HID",
                "device_type_id": 20066,
                "vid": f"0x{dev['vendor_id']:04x}",
                "pid": f"0x{dev['product_id']:04x}",
                "serial_number": dev.get("serial_number") or "",
                "usage_page": f"0x{int(dev.get('usage_page') or 0):04x}",
                "usage": f"0x{int(dev.get('usage') or 0):04x}",
                "interface_number": int(dev.get("interface_number") or -1),
                "is_present": True,
                "pkcs11_supported": False,
                "pcsc_supported": False,
            })
        return out

    @staticmethod
    def present() -> bool:
        return len(HaitaiHID.enumerate()) > 0

    # -- basic transport ----------------------------------------------------

    def _read_report(self) -> bytes:
        resp = self._dev.read(REPORT_SIZE, timeout_ms=READ_TIMEOUT_MS)
        if not resp:
            raise RuntimeError("hid read timeout")
        resp = bytes(resp)
        # hidapi on macOS strips report id 0 -> 64 bytes; normalise to 65
        if len(resp) == REPORT_SIZE - 1:
            resp = b"\x00" + resp
        if len(resp) != REPORT_SIZE:
            raise RuntimeError(f"unexpected report length {len(resp)}")
        return resp

    def transmit(self, apdu: bytes, expect_ok: bool = True) -> Tuple[int, bytes]:
        if self._dev is None:
            raise RuntimeError("device not open")
        frame = build_tx_frame(apdu)
        w = self._dev.write(frame)
        if w < 0:
            raise RuntimeError(f"hid write failed ({w})")
        first = self._read_report()
        total = rx_total_length(first)
        buf = bytearray(first)
        # continuation reports: [0]=report id, payload from [1]
        while len(buf) < total:
            nxt = self._read_report()
            buf.extend(nxt[1:])
        sw, data = parse_rx_frame(bytes(buf[:total]))
        if expect_ok and sw != SW_OK:
            raise RuntimeError(f"APDU {apdu[:4].hex()} failed, SW=0x{sw:04x}")
        return sw, data

    # -- ISO7816 helpers ----------------------------------------------------

    def select_mf(self) -> bytes:
        sw, data = self.transmit(APDU_SELECT_MF)
        self._selected_df = 0x3F00
        self._selected_ef = None
        return data

    def select_df(self, fid: int) -> bytes:
        apdu = bytes([0x00, 0xA4, 0x00, 0x00, 0x02, (fid >> 8) & 0xFF, fid & 0xFF])
        sw, data = self.transmit(apdu)
        self._selected_df = fid
        self._selected_ef = None
        return data

    def select_ef(self, fid: int) -> bytes:
        apdu = bytes([0x00, 0xA4, 0x02, 0x00, 0x02, (fid >> 8) & 0xFF, fid & 0xFF])
        sw, data = self.transmit(apdu)
        self._selected_ef = fid
        return data

    def read_binary(self, offset: int, le: int) -> bytes:
        apdu = bytes([0x00, 0xB0, (offset >> 8) & 0xFF, offset & 0xFF, le & 0xFF])
        sw, data = self.transmit(apdu)
        return data

    def read_file(self, fid: int) -> bytes:
        """Select EF then read the whole content.

        The token rejects READ BINARY when Le exceeds the remaining bytes
        (SW=0x6700), so the tail must be read with a shrinking Le instead of a
        fixed 0x80 -- otherwise the last partial chunk is lost and long files
        (e.g. 1013-byte certificates) come back truncated.
        """
        self.select_ef(fid)
        out = bytearray()
        offset = 0
        for _ in range(4096):
            chunk = None
            for le in (0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01):
                try:
                    candidate = self.read_binary(offset, le)
                except RuntimeError:
                    continue
                if candidate:
                    chunk = candidate
                    break
            if not chunk:
                break
            out.extend(chunk)
            offset += len(chunk)
        return bytes(out)

    def get_challenge(self, n: int = 8) -> bytes:
        apdu = bytes([0x00, 0x84, 0x00, 0x00, n & 0xFF])
        sw, data = self.transmit(apdu)
        return data

    def get_data(self, p2: int) -> bytes:
        apdu = bytes([0x80, 0xCA, 0x00, p2 & 0xFF, 0x01])
        sw, data = self.transmit(apdu)
        return data

    def get_verify_pin_mode(self) -> int:
        return self.get_data(0x16)[0]

    def get_dev_info(self) -> Dict[str, Any]:
        # 'TH'+0003 = device serial marker seen on the sample token
        try:
            serial = self.get_data(0x15).decode("ascii", "ignore")
        except Exception:
            serial = ""
        try:
            mode = self.get_verify_pin_mode()
        except Exception:
            mode = -1
        return {
            "label": "HaiKey",
            "manufacturer": "Haitai",
            "serial_number": serial,
            "pin_verify_mode": mode,
            "transport": "hid",
            "vid": f"0x{HAITAI_VENDOR_ID:04x}",
            "pid": f"0x{next(iter(HAITAI_PRODUCT_IDS)):04x}",
        }

    # -- PIN ---------------------------------------------------------------

    def verify_pin(self, pin: str, pin_type: int = 0x2A) -> Tuple[bool, Optional[int]]:
        """Verify user PIN. Returns (ok, retries_left).

        pin_type: 0x2A = user PIN (matches HSVerifyUserPin's arg2).
        """
        if self._selected_df != 0x3F00:
            self.select_mf()
        block = haitai_pin_block(pin)
        apdu = bytes([0x00, 0x20, 0x00, pin_type, len(block)]) + block
        try:
            sw, data = self.transmit(apdu, expect_ok=False)
        except RuntimeError as e:
            logger.warning("verify_pin transport error: %s", e)
            return False, None
        if sw == SW_OK:
            return True, -1
        if (sw & SW_RETRY_MASK) == SW_WRONG_PIN_PREFIX:
            return False, sw & 0x000F
        logger.warning("verify_pin unexpected SW=0x%04x", sw)
        return False, -1

    # -- certificates --------------------------------------------------------

    def export_certificate(self, sign: bool = True) -> bytes:
        """Read the signing (7F50) or encryption (7F80) certificate."""
        if self._selected_df != DF_CERT:
            if self._selected_df != 0x3F00:
                self.select_mf()
            self.select_df(DF_CERT)
        fid = EF_CERT_SIGN if sign else EF_CERT_ENC
        return self.read_file(fid)

    # -- SM2 ----------------------------------------------------------------

    def sm2_sign(self, data_hash: bytes, key_id: int = EF_CONTAINER_0) -> bytes:
        """SM2 signature of a 32-byte hash. Returns R||S (64 bytes).

        data_hash must already be the 32-byte digest (e.g. SM3); the token
        consumes it directly.
        """
        if len(data_hash) != 32:
            raise ValueError("SM2 sign expects a 32-byte hash")
        if self._selected_df != DF_CERT:
            if self._selected_df != 0x3F00:
                self.select_mf()
            self.select_df(DF_CERT)
        if self._selected_ef != key_id:
            self.select_ef(key_id)
        apdu = bytes([0xE0, 0x03, (key_id >> 8) & 0xFF, key_id & 0xFF, len(data_hash)]) + data_hash
        sw, data = self.transmit(apdu)
        if len(data) != 64:
            raise RuntimeError(f"unexpected signature length {len(data)}")
        return data


    def ecc_sign(self, digest32: bytes) -> bytes:
        """Alias of sm2_sign() so this driver is interchangeable with GM3000HID."""
        return self.sm2_sign(digest32)


# ---------------------------------------------------------------------------
# Manager (mirrors longmai_hid's shape)
# ---------------------------------------------------------------------------

class HaitaiHIDManager:
    def list_devices(self) -> List[Dict[str, Any]]:
        return HaitaiHID.enumerate()

    def get_device_count(self) -> int:
        return len(self.list_devices())


_manager: Optional[HaitaiHIDManager] = None


def get_haitai_manager() -> HaitaiHIDManager:
    global _manager
    if _manager is None:
        _manager = HaitaiHIDManager()
    return _manager
