"""
ukey-bridge-service — macOS Native UKey JSON-RPC Bridge Service

Architecture:
  Browser JavaScript
      ↓ WebSocket wss://127.0.0.1:21061/xtxapp
      ↓ HTTP POST  https://127.0.0.1:21061/api/<method>
  ┌─────────────────────────────────┐
  │  ukey_bridge/server.py        │  ← aiohttp async server
  │  ukey_bridge/api_handlers.py  │  ← JSON-RPC dispatcher
  │  ukey_bridge/device_manager.py│  ← USB Key enumeration
  │  ukey_bridge/smartcard.py     │  ← PC/SC wrapper
  │  ukey_bridge/pkcs11_bridge.py │  ← PKCS#11 interface
  │  ukey_bridge/crypto_ops.py    │  ← SM2/SM3/SM4 + RSA
  │  ukey_bridge/cert_manager.py  │  ← X.509 certificate ops
  └───────────┬─────────────────────┘
              ↓ pyscard / python-pkcs11 / CTK
  ┌─────────────────────────────────┐
  │  macOS CCID Driver (built-in)   │
  └───────────┬─────────────────────┘
              ↓ USB
  ┌─────────────────────────────────┐
  │  USB Key (ePass2000/3000, etc)  │
  └─────────────────────────────────┘
"""

__version__ = "2.2.0"
__author__ = "ukey-jsonrpc-macos"
