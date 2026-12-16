"""Haitai HaiKey HID regressions replaying frames captured from a real token."""

import unittest

from bjca_service import haitai_hid
from bjca_service.haitai_hid import (
    HaitaiHID, build_tx_frame, haitai_pin_block, parse_rx_frame,
)


def report(hexstr):
    data = bytes.fromhex(hexstr)
    return data + b"\x00" * (65 - len(data))


# Responses captured on VID 5448 / PID 0003 (Windows probe, 2026-12-16)
SELECT_MF = report("000000116f0c8406486169746169a5028800900073")
SELECT_DF_6F04 = report("000000106f0b840748616944466f04a5009000eb")
SELECT_EF_7F30 = report("0000000f6f0aa5089f0c057f301000249000ba")
SW_9000 = report("00000003900093")
SW_63C9 = report("0000000363c9a9")
SIGN_1 = bytes.fromhex(
    "000000438ba469d1a24d460ebf29019f757096b73b1eb0b33e751f892fb9c072e434"
    "12076e4ab13eff7ab69fadbac8c3dbdbb4720c1a373116fb119374abdc7c2f")
SIGN_2 = bytes.fromhex("001f46859000fb") + b"\xff" * 58
SIGNATURE = bytes.fromhex(
    "8ba469d1a24d460ebf29019f757096b73b1eb0b33e751f892fb9c072e4341207"
    "6e4ab13eff7ab69fadbac8c3dbdbb4720c1a373116fb119374abdc7c2f1f4685")
HASH = bytes.fromhex(
    "F4A1C1F12B78E20438D55214D2713BEDB0B5C26E34F6C8F07D79615D5AA2778C")
PUBKEY = (
    "049248e429e4af1ccc2674e9255b12a6611e26ba2b683392d5253046654d1598ec"
    "46b38451711068a7697f7d074de25ae672178c863b784e20d91651a057718146")


class FakeHid:
    """hidapi stand-in: records writes, returns reports without report id (as macOS does)."""

    def __init__(self, reports):
        self.reports = list(reports)
        self.writes = []

    def write(self, frame):
        self.writes.append(bytes(frame))
        return len(frame)

    def read(self, size, timeout_ms=0):
        return list(self.reports.pop(0)[1:]) if self.reports else []


def device(reports):
    dev = HaitaiHID()
    dev._dev = FakeHid(reports)
    return dev


class PinBlockTests(unittest.TestCase):
    """PIN block = iterative MD5 + BCD filter; only the properties are asserted
    so no real PIN (or its derived block) lives in the repository."""

    @staticmethod
    def _bcd(b):
        return (b & 0x0F) <= 9 and (b & 0xF0) <= 0x90

    def test_block_is_six_bcd_bytes(self):
        for pin in ("123456", "000000", "abcdef", "1", "12", "999999999999"):
            block = haitai_pin_block(pin)
            self.assertEqual(len(block), 6, pin)
            self.assertTrue(all(self._bcd(b) for b in block), pin)

    def test_block_matches_vendor_dll_output(self):
        # Non-real PIN vectors captured from GEA20066.dll 0x10001058 on Windows.
        vectors = {
            "000000": "671472903202", "123456": "394959565788",
            "111112": "951000877317", "211111": "940378890892",
            "121111": "796945005567", "1": "423823825075",
            "12": "775927671096", "abcdef": "501709895058",
        }
        for pin, expected in vectors.items():
            self.assertEqual(haitai_pin_block(pin).hex(), expected, pin)

    def test_block_is_deterministic_and_pin_sensitive(self):
        self.assertEqual(haitai_pin_block("123456"), haitai_pin_block("123456"))
        self.assertNotEqual(haitai_pin_block("123456"), haitai_pin_block("123457"))


class FrameTests(unittest.TestCase):
    def test_tx_frame_layout(self):
        frame = build_tx_frame(bytes.fromhex("00a40000023f00"))
        self.assertEqual(len(frame), 65)
        self.assertEqual(frame[:11].hex(), "00a1000700a40000023f00")
        self.assertEqual(frame[11:], b"\x00" * 54)

    def test_parse_rejects_bad_checksum(self):
        bad = bytearray(SW_9000)
        bad[6] ^= 1
        with self.assertRaises(RuntimeError):
            parse_rx_frame(bytes(bad))


class DeviceTests(unittest.TestCase):
    def test_verify_pin_selects_mf_then_sends_pin_block(self):
        dev = device([SELECT_MF, SW_9000])
        self.assertEqual(dev.verify_pin("123456"), (True, -1))
        self.assertEqual(dev._dev.writes[0][4:11].hex(), "00a40000023f00")
        self.assertEqual(dev._dev.writes[1][:15].hex(),
                         "00a1000b0020002a06394959565788")

    def test_verify_pin_wrong_reports_retries(self):
        dev = device([SELECT_MF, SW_63C9])
        self.assertEqual(dev.verify_pin("000000"), (False, 9))

    def test_sign_assembles_two_reports(self):
        dev = device([SELECT_MF, SELECT_DF_6F04, SELECT_EF_7F30, SIGN_1, SIGN_2])
        self.assertEqual(dev.sm2_sign(HASH), SIGNATURE)
        self.assertEqual(dev._dev.writes[-1][4:9].hex(), "e0037f3020")

    def test_signature_is_raw_r_s_over_hash(self):
        from gmssl import sm2
        crypt = sm2.CryptSM2(public_key=PUBKEY, private_key="")
        self.assertTrue(crypt.verify(SIGNATURE.hex(), HASH))

    @staticmethod
    def _resp(data, sw=0x9000):
        body = data + bytes([(sw >> 8) & 0xFF, sw & 0xFF])
        frame = bytearray(b"\x00\x00") + (len(body) + 1).to_bytes(2, "big") + body
        frame.append(haitai_hid._xor_bytes(frame[1:]))
        first, rest = bytes(frame[:65]), bytes(frame[65:])
        out = [first + b"\x00" * (65 - len(first))]
        while rest:
            part, rest = rest[:64], rest[64:]
            out.append(b"\x00" + part + b"\x00" * (64 - len(part)))
        return out

    def _file_device(self, content):
        """Fake token answering READ BINARY like the real one: SW 6700 when
        Le exceeds the bytes left in the file."""
        reports = [SELECT_EF_7F30]
        writes = []

        class Token(FakeHid):
            def write(self, frame):
                writes.append(bytes(frame))
                apdu = bytes(frame[4:4 + ((frame[2] << 8) | frame[3])])
                if apdu[:2] == b"\x00\xb0":
                    offset = (apdu[2] << 8) | apdu[3]
                    le = apdu[4]
                    left = content[offset:]
                    if le > len(left):
                        reports.extend(DeviceTests._resp(b"", sw=0x6700))
                    else:
                        reports.extend(DeviceTests._resp(left[:le]))
                return len(frame)

            def read(self, size, timeout_ms=0):
                return list(reports.pop(0)[1:]) if reports else []

        dev = HaitaiHID()
        dev._dev = Token([])
        return dev, writes

    def test_read_file_retries_tail_with_shrinking_le(self):
        chunk = bytes(range(0x80))
        tail = b"\x30\x82\x03\xf1"      # 4 bytes -> only Le <= 4 is accepted
        dev, writes = self._file_device(chunk + tail)
        self.assertEqual(dev.read_file(0x7F50), chunk + tail)
        # offset 0: Le 0x80 ok; offset 0x80: 0x80..0x08 rejected, 0x04 ok;
        # then EOF: every Le rejected.
        self.assertEqual([w[8] for w in writes[1:]],
                         [0x80, 0x80, 0x40, 0x20, 0x10, 0x08, 0x04,
                          0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01])

    def test_read_file_returns_full_1013_byte_certificate(self):
        # 1013 % 0x80 = 117: the exact tail that used to be lost
        cert = b"\x30\x82\x03\xf1" + bytes(range(256)) * 3 + b"\x00" * 241
        self.assertEqual(len(cert), 1013)
        dev, _ = self._file_device(cert)
        self.assertEqual(dev.read_file(0x7F50), cert)


class DeviceManagerIntegrationTests(unittest.TestCase):
    """device_manager must route HaiKey through the shared gm3000 accessors."""

    def _manager(self, pin="123456", verify=(True, -1)):
        from bjca_service import device_manager as dm

        mgr = dm.DeviceManager.__new__(dm.DeviceManager)
        mgr._haitai_detect = type("D", (), {"list_devices": lambda self: [{"product": "HaiKey", "serial_number": "TH0003"}],
                                           "get_device_count": lambda self: 1})()
        mgr._haitai = None
        mgr._haitai_ready = False
        mgr._haitai_info = None
        mgr._haitai_cert = None
        mgr._gm3000 = None
        mgr._gm3000_ready = False
        mgr._gm3000_cert = None

        calls = []

        class FakeToken:
            def open(self): calls.append("open")
            def close(self): calls.append("close")
            def get_dev_info(self): return {"label": "HaiKey"}
            def export_certificate(self, sign=True): return b"\x30\x82cert"
            def verify_pin(self, p): calls.append(("verify", p)); return verify

        mgr._HaitaiHID = FakeToken
        return mgr, calls

    def test_init_haitai_caches_cert_and_exposes_gm3000_alias(self):
        mgr, calls = self._manager()
        import bjca_service.device_manager as dm
        original = dm.HaitaiHID
        dm.HaitaiHID = lambda: mgr._HaitaiHID()
        try:
            self.assertTrue(mgr._init_haitai("123456"))
        finally:
            dm.HaitaiHID = original
        self.assertEqual(calls, ["open", ("verify", "123456")])
        self.assertIs(mgr.gm3000, mgr._haitai)
        self.assertEqual(mgr.gm3000_cert, b"\x30\x82cert")
        self.assertEqual(mgr.get_container_count(), 1)
        self.assertEqual(mgr.list_containers()[0].container_name, "unitCert00")

    def test_init_haitai_rejects_wrong_pin(self):
        mgr, calls = self._manager(verify=(False, 9))
        import bjca_service.device_manager as dm
        original = dm.HaitaiHID
        dm.HaitaiHID = lambda: mgr._HaitaiHID()
        try:
            self.assertFalse(mgr._init_haitai("000000"))
        finally:
            dm.HaitaiHID = original
        self.assertIsNone(mgr.gm3000)
        self.assertIn("close", calls)

    def test_presence_reports_haitai(self):
        mgr, _ = self._manager()
        mgr._sc = type("S", (), {"list_readers": lambda self: []})()
        mgr._longmai_detect = type("L", (), {"list_devices": lambda self: []})()
        info = mgr.get_presence_info()
        self.assertTrue(info["present"])
        self.assertEqual(info["device_type"], "HAITAI_HAIKEY")


if __name__ == "__main__":
    unittest.main()
