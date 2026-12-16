#!/bin/bash
# 本地 CA 桥服务三步验证：服务健康 → 设备识别 → 设备证书
# 用法：bash tools/check_ca_bridge.sh

BASE=https://127.0.0.1:21061
API="$BASE/api"

say() { printf '\n=== %s\n' "$1"; }

say "1. 桥服务健康"
curl -sk --max-time 5 "$BASE/health" || echo "!! 服务未响应（检查 launchctl list | grep ukey-bridge）"
echo

say "2. 设备列表"
curl -sk --max-time 8 -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","method":"list_devices","params":{},"id":1}'
echo

say "3. 设备证书（只读，不需要 PIN）"
curl -sk --max-time 15 -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","method":"list_certificates","params":{},"id":1}' \
  | python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    print("  返回不是 JSON"); raise SystemExit
err = d.get("error")
if err:
    print("  !! 报错:", err.get("message"))
    if "ShortData" in str(err) or "parse" in str(err).lower():
        print("  → 疑似读文件被截断（Le > 剩余长度，SW=0x6700 被当成文件结束）")
    raise SystemExit
for c in d.get("result", {}).get("certificates", []):
    print("  subject :", c.get("subject"))
    print("  issuer  :", c.get("issuer"))
    print("  valid   :", c.get("not_before"), "->", c.get("not_after"))
    print("  key     :", c.get("public_key_algorithm"), c.get("public_key_size"))
    print()
'

say "提示"
echo "  devices_connected 应为 1；证书能出主体名+有效期 = 设备层与桥都通。"
echo "  验 PIN / 签名不要在这里做，也不能代用户输入 PIN。"
