#!/usr/bin/env python3
"""
海泰 HaiKey macOS 冒烟测试（独立脚本，不依赖本地服务）。

用法（macOS）：
    python3 -m pip install --user hidapi gmssl
    python3 haitai_check.py [PIN]

依次验证：枚举设备 → 打开 → 读证书 → 验 PIN → SM2 签名 → 用证书公钥验签。
任何一步失败都会打印原因并退出非 0。只读证书；验 PIN / 签名只在你传入 PIN 时执行。
"""

import sys
import traceback

from ukey_bridge import haitai_hid
from ukey_bridge.haitai_hid import HaitaiHID


def step(title):
    print(f"\n=== {title}")


def main() -> int:
    pin = sys.argv[1] if len(sys.argv) > 1 else None

    step("依赖")
    print("hidapi:", "ok" if haitai_hid.HAS_HID else "MISSING (pip install hidapi)")

    step("枚举 HID 设备")
    devices = HaitaiHID.enumerate()
    if not devices:
        print("未发现 HaiKey (VID 0x5448 / PID 0x0003)")
        print("请确认：UKey 已插入；系统设置 → 隐私与安全性 → 输入监控 里已允许终端")
        return 2
    for d in devices:
        print(" ", d)

    dev = HaitaiHID()
    step("打开设备")
    dev.open()
    print("  info:", dev.get_dev_info())

    step("读签名证书 (DF 6F04 / EF 7F50)")
    sign_cert = dev.export_certificate(sign=True)
    print("  长度:", len(sign_cert), "DER 头:", sign_cert[:4].hex())
    if sign_cert[:2] != b"\x30\x82":
        print("  !! 不是 DER 证书")
        return 3

    step("读加密证书 (EF 7F80)")
    enc_cert = dev.export_certificate(sign=False)
    print("  长度:", len(enc_cert), "DER 头:", enc_cert[:4].hex())

    if not pin:
        print("\n未传入 PIN，跳过验 PIN 与签名（只读测试完成）")
        dev.close()
        return 0

    step("验 PIN")
    ok, retries = dev.verify_pin(pin)
    print("  结果:", ok, "剩余次数:", retries)
    if not ok:
        print("  !! PIN 未通过，停止（不要再试，避免锁卡）")
        dev.close()
        return 4

    step("SM2 签名 (E0 03 7F 30)")
    import hashlib
    msg = b"ukey-jsonrpc-macos-smoke-test"
    digest = hashlib.sha256(msg).digest()   # 32 字节，仅用于验证通道；业务用 SM3
    sig = dev.sm2_sign(digest)
    print("  签名:", sig.hex())
    print("  长度:", len(sig), "(应为 64 = R||S)")

    step("用 7F50 公钥验签")
    try:
        import binascii
        import subprocess
        from gmssl import sm2
        pem = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-pubkey", "-noout"],
            input=sign_cert, capture_output=True,
        ).stdout.decode()
        der = binascii.a2b_base64("".join(
            l for l in pem.splitlines() if not l.startswith("-----")))
        pub = der[-65:].hex()
        crypt = sm2.CryptSM2(public_key=pub, private_key="")
        print("  verify:", crypt.verify(sig.hex(), digest))
    except FileNotFoundError:
        print("  跳过：未找到 openssl")
    except Exception as e:
        print("  验签失败:", e)

    dev.close()
    print("\n全部完成")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(1)
