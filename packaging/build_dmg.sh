#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export COPYFILE_DISABLE=1
export COPY_EXTENDED_ATTRIBUTES_DISABLE=1
BUILD_DIR="$ROOT_DIR/build"
STAGE_DIR="$BUILD_DIR/stage"
PAYLOAD_DIR="$BUILD_DIR/payload"
SCRIPTS_DIR="$BUILD_DIR/scripts"
DIST_DIR="$ROOT_DIR/dist"
PKG_ID="io.github.ukey.jsonrpc-macos"
PKG_NAME="UKey-JSONRPC-Bridge.pkg"
DMG_NAME="UKey-JSONRPC-Bridge.dmg"
VERSION="2.2.0"

SITE_PACKAGES="${SITE_PACKAGES:-$(python3 - <<'PY'
import site
print(site.getusersitepackages())
PY
)}"

echo "Building UKey DMG..."
rm -rf "$BUILD_DIR" "$DIST_DIR"
mkdir -p "$STAGE_DIR/ukey-jsonrpc-macos" "$PAYLOAD_DIR/Library/Application Support/UKey-JSONRPC-Bridge" "$SCRIPTS_DIR" "$DIST_DIR"

echo "Copying service files..."
ditto --norsrc --noextattr "$ROOT_DIR/ukey_bridge" "$PAYLOAD_DIR/Library/Application Support/UKey-JSONRPC-Bridge/ukey_bridge"
mkdir -p "$PAYLOAD_DIR/Library/Application Support/UKey-JSONRPC-Bridge/config"
install -m 0644 "$ROOT_DIR/config/client_setup.ini" "$PAYLOAD_DIR/Library/Application Support/UKey-JSONRPC-Bridge/config/client_setup.ini"
install -m 0644 "$ROOT_DIR/requirements.txt" "$PAYLOAD_DIR/Library/Application Support/UKey-JSONRPC-Bridge/requirements.txt"
install -m 0644 "$ROOT_DIR/README.md" "$PAYLOAD_DIR/Library/Application Support/UKey-JSONRPC-Bridge/README.md"
ditto --norsrc --noextattr "$ROOT_DIR/extensions/chrome" "$PAYLOAD_DIR/Library/Application Support/UKey-JSONRPC-Bridge/Chrome-Extension"

echo "Copying Python vendor dependencies..."
VENDOR="$PAYLOAD_DIR/Library/Application Support/UKey-JSONRPC-Bridge/vendor"
mkdir -p "$VENDOR"
python3 "$ROOT_DIR/packaging/copy_vendor.py" "$SITE_PACKAGES" "$VENDOR"
PYTHONNOUSERSITE=1 PYTHONPATH="$VENDOR" python3 - <<'PY'
from cryptography.x509 import Certificate
if not hasattr(Certificate, "not_valid_before_utc"):
    raise SystemExit("Packaged cryptography must be >=42.0.0; select compatible SITE_PACKAGES")
PY

cat > "$SCRIPTS_DIR/preinstall" <<'SCRIPT'
#!/bin/bash
set -euo pipefail

TARGET_USER="$(stat -f %Su /dev/console)"
USER_HOME="$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory | awk '{print $2}')"
USER_ID="$(id -u "$TARGET_USER")"
PLIST="$USER_HOME/Library/LaunchAgents/io.github.ukey.jsonrpc-bridge.plist"

launchctl bootout "gui/$USER_ID" "$PLIST" >/dev/null 2>&1 || true
rm -rf "$USER_HOME/.ukey-bridge/runtime" "$USER_HOME/.ukey-bridge/pycache"
rm -f "$PLIST"
rm -rf "/Library/Application Support/UKey-JSONRPC-Bridge"
rm -rf "/Users/Shared/UKey-Bridge-Extension"

pkgutil --forget io.github.ukey.jsonrpc-macos >/dev/null 2>&1 || true
pkgutil --forget io.github.ukey.jsonrpc-macos >/dev/null 2>&1 || true

exit 0
SCRIPT
chmod +x "$SCRIPTS_DIR/preinstall"

cat > "$SCRIPTS_DIR/postinstall" <<'SCRIPT'
#!/bin/bash
set -euo pipefail

TARGET_USER="${USER:-}"
if [ "$TARGET_USER" = "root" ] && [ -n "${SUDO_USER:-}" ]; then
    TARGET_USER="$SUDO_USER"
fi
if [ -z "$TARGET_USER" ]; then
    TARGET_USER="$(stat -f %Su /dev/console)"
fi
USER_HOME="$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory | awk '{print $2}')"
USER_ID="$(id -u "$TARGET_USER")"

APP_SRC="/Library/Application Support/UKey-JSONRPC-Bridge"
RUN_DIR="$USER_HOME/.ukey-bridge/runtime"
LOG_DIR="$USER_HOME/.ukey-bridge/log"
PYCACHE_DIR="$USER_HOME/.ukey-bridge/pycache"
BIN_DIR="$RUN_DIR/bin"
LAUNCHER="$BIN_DIR/UKey-JSONRPC-Bridge"
LAUNCH_AGENTS="$USER_HOME/Library/LaunchAgents"
PLIST="$LAUNCH_AGENTS/io.github.ukey.jsonrpc-bridge.plist"
SHARED_EXTENSION="/Users/Shared/UKey-Bridge-Extension"

mkdir -p "$RUN_DIR" "$LOG_DIR" "$PYCACHE_DIR" "$BIN_DIR" "$LAUNCH_AGENTS" "$SHARED_EXTENSION"
ditto --norsrc --noextattr "$APP_SRC/ukey_bridge" "$RUN_DIR/ukey_bridge"
ditto --norsrc --noextattr "$APP_SRC/config" "$RUN_DIR/config"
ditto --norsrc --noextattr "$APP_SRC/vendor" "$RUN_DIR/vendor"
install -m 0644 "$APP_SRC/requirements.txt" "$RUN_DIR/requirements.txt"
install -m 0644 "$APP_SRC/README.md" "$RUN_DIR/README.md"
ditto --norsrc --noextattr "$APP_SRC/Chrome-Extension" "$SHARED_EXTENSION"

cat > "$LAUNCHER" <<'LAUNCHER'
#!/bin/bash
set -euo pipefail

RUN_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$RUN_DIR"

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-}"
export PYTHONPATH="$RUN_DIR/vendor:$RUN_DIR"
export PYTHONPYCACHEPREFIX="${PYTHONPYCACHEPREFIX:-$HOME/.ukey-bridge/pycache}"

PYTHON_BIN="$(command -v python3)"
exec -a "UKey JSON-RPC Bridge" "$PYTHON_BIN" -m ukey_bridge.server "$@"
LAUNCHER
chmod 755 "$LAUNCHER"

cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.github.ukey.jsonrpc-bridge</string>
    <key>ProgramArguments</key>
    <array>
        <string>$LAUNCHER</string>
        <string>--host</string>
        <string>127.0.0.1</string>
        <string>--port</string>
        <string>21061</string>
        <string>--log-level</string>
        <string>info</string>
    </array>
    <key>WorkingDirectory</key>
    <string>$RUN_DIR</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>$LOG_DIR/stdout.log</string>
    <key>StandardErrorPath</key>
    <string>$LOG_DIR/stderr.log</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
        <key>PYTHONPATH</key>
        <string>$RUN_DIR/vendor:$RUN_DIR</string>
        <key>PYTHONPYCACHEPREFIX</key>
        <string>$PYCACHE_DIR</string>
    </dict>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
</dict>
</plist>
PLIST

chown -R "$TARGET_USER":staff "$USER_HOME/.ukey-bridge" "$PLIST" "$SHARED_EXTENSION"
chmod 644 "$PLIST"

launchctl bootout "gui/$USER_ID" "$PLIST" >/dev/null 2>&1 || true
launchctl bootstrap "gui/$USER_ID" "$PLIST" >/dev/null 2>&1 || true
launchctl kickstart -k "gui/$USER_ID/io.github.ukey.jsonrpc-bridge" >/dev/null 2>&1 || true

exit 0
SCRIPT
chmod +x "$SCRIPTS_DIR/postinstall"

echo "Building pkg..."
find "$PAYLOAD_DIR" "$STAGE_DIR" -name '._*' -delete
xattr -cr "$PAYLOAD_DIR" "$STAGE_DIR" 2>/dev/null || true
pkgbuild \
  --root "$PAYLOAD_DIR" \
  --scripts "$SCRIPTS_DIR" \
  --filter '.*/\._[^/]*$' \
  --filter '.*/\.DS_Store$' \
  --filter '.*/__MACOSX(/.*)?$' \
  --identifier "$PKG_ID" \
  --version "$VERSION" \
  --install-location "/" \
  "$DIST_DIR/$PKG_NAME"

echo "Removing macOS metadata sidecars from pkg payload..."
CLEAN_PKG_DIR="$BUILD_DIR/pkg-expanded"
rm -rf "$CLEAN_PKG_DIR"
pkgutil --expand "$DIST_DIR/$PKG_NAME" "$CLEAN_PKG_DIR"
find "$CLEAN_PKG_DIR" -name '._*' -delete

PAYLOAD_COUNT="$(
  cd "$PAYLOAD_DIR"
  find . \( -name '._*' -o -name '.DS_Store' \) -prune -o -print | wc -l | tr -d ' '
)"
PAYLOAD_KB="$(du -sk "$PAYLOAD_DIR" | awk '{print $1}')"

(
  cd "$PAYLOAD_DIR"
  find . \( -name '._*' -o -name '.DS_Store' \) -prune -o -print \
    | LC_ALL=C sort \
    | COPYFILE_DISABLE=1 cpio -o --format odc \
    | gzip -c > "$CLEAN_PKG_DIR/Payload"
)
mkbom "$PAYLOAD_DIR" "$CLEAN_PKG_DIR/Bom"
perl -0pi -e "s#<payload numberOfFiles=\"[0-9]+\" installKBytes=\"[0-9]+\"/>#<payload numberOfFiles=\"$PAYLOAD_COUNT\" installKBytes=\"$PAYLOAD_KB\"/>#" "$CLEAN_PKG_DIR/PackageInfo"
pkgutil --flatten "$CLEAN_PKG_DIR" "$DIST_DIR/$PKG_NAME.clean"
mv "$DIST_DIR/$PKG_NAME.clean" "$DIST_DIR/$PKG_NAME"

echo "Building DMG..."
mkdir -p "$STAGE_DIR/dmg"
install -m 0644 "$DIST_DIR/$PKG_NAME" "$STAGE_DIR/dmg/$PKG_NAME"
ditto --norsrc --noextattr "$ROOT_DIR/extensions/chrome" "$STAGE_DIR/dmg/Chrome-Extension"
install -m 0644 "$ROOT_DIR/docs/UKey-JSONRPC-Bridge-安装指南.md" "$STAGE_DIR/dmg/安装指南.md"
cat > "$STAGE_DIR/dmg/README-安装说明.txt" <<'TXT'
UKey JSON-RPC Bridge 安装说明

1. 双击 UKey-JSONRPC-Bridge.pkg 安装；已安装 2.0 时会自动覆盖升级。
2. 安装完成后，本地服务会自动启动，原有本地证书会保留。
3. 首次使用或新证书信任：打开终端执行以下命令将本地证书添加到当前用户信任（若弹出密码请输入 Mac 登录密码）：
   security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" "$HOME/.ukey-bridge/certs/server.crt"
4. 完全退出 Chrome（Command + Q）并重新打开，访问验证地址：https://127.0.0.1:21061/health
   页面应直接显示 status: ok 且无证书安全警告（切勿使用点击高级跳过警告的方式）。
5. 服务地址：https://127.0.0.1:21061
6. 插入或拔出已支持的 UKey 后，系统会弹出“UKey 已插入 / UKey 已拔出”通知（devices_connected 为 1 表示识别到 UKey）。
7. macOS 后台项目中会显示为 UKey JSON-RPC Bridge。
8. Chrome 打开 chrome://extensions，启用“开发者模式”。
9. 点击“加载已解压的扩展程序”，选择 /Users/Shared/UKey-Bridge-Extension。
10. 重新打开交易平台证书登录页。

详细步骤与故障排查请看同目录的“安装指南.md”。

已验证：Longmai GM3000 / 兼容证书登录页面。
TXT

hdiutil create \
  -volname "UKey JSON-RPC Bridge" \
  -srcfolder "$STAGE_DIR/dmg" \
  -ov \
  -format UDZO \
  "$DIST_DIR/$DMG_NAME"

echo "Done:"
echo "  $DIST_DIR/$PKG_NAME"
echo "  $DIST_DIR/$DMG_NAME"
