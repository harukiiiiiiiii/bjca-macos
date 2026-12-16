from pathlib import Path


def test_upgrade_installation_contract():
    build = Path("packaging/build_dmg.sh").read_text()

    assert 'PKG_ID="io.github.ukey.jsonrpc-macos"' in build
    assert 'VERSION="2.1.2"' in build
    assert "pkgutil --forget io.github.ukey.jsonrpc-macos" in build
    assert "pkgutil --forget io.github.ukey.jsonrpc-macos" in build
    assert 'SHARED_EXTENSION="/Users/Shared/UKey-Bridge-Extension"' in build
    assert 'rm -rf "$USER_HOME/.ukey-bridge"' not in build
    assert Path("docs/UKey-JSONRPC-Bridge-安装指南.md").exists()


if __name__ == "__main__":
    test_upgrade_installation_contract()
    print("upgrade installation contract: ok")
