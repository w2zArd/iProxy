# iProxy 2.2.2-r1 构建与回归

使用 Linux x86_64、Python 3.11 或更高版本、PyYAML、OpenSSL 命令行和 Node.js 20 或更新版本。脚本读取已校验的 Mihomo v1.19.34 amd64-v1 ELF 或官方 gzip。无参数构建会尝试从上游下载已固定散列的 gzip。上游源码及许可在 upstream、LICENSES、NOTICE。自研代码采用 MIT。

以下命令在源码目录执行。把 CORE 改为已有的官方二进制路径。也可先从随附的 IPK 提取同一核心。

```sh
mkdir -p dist
tar -xzOf /path/to/iProxy_2.2.1-r1_x86_64.ipk ./data.tar.gz | tar -xzO ./usr/libexec/iproxy/mihomo >dist/mihomo
chmod 755 dist/mihomo
CORE="$PWD/dist/mihomo"
python3 -B build.py "$CORE" dist
python3 -B tests/verify_ipk.py dist/iProxy_2.2.2-r1_x86_64.ipk
M_CORE="$CORE" python3 -B -m unittest discover -s tests -p 'test_*.py' -v
python3 -B tests/preview.py dist/iProxy-2.2.2-Preview.html
node tests/luci-smoke.cjs --contract
node tests/privacy-score.cjs
node tests/preview-dom.cjs dist/iProxy-2.2.2-Preview.html
```

本次跨版本对照需要上一版原始 IPK 和本次 IPK。它校验上一版散列，核对包元数据、脚本、配置、核心及现有接口，并在内存中模拟文件覆盖。不同环境的 gzip 头或压缩库版本可能改变重建散列。

```sh
python3 -B tests/upgrade_same_package.py /path/to/iProxy_2.2.1-r1_x86_64.ipk dist/iProxy_2.2.2-r1_x86_64.ipk
```

tools/migrate-r7.py 和 tests/rehearse.py 专用于历史版本 R7 到 2.0.0 的迁移，不用于安装 2.2.1。tests/test_hooks.py 使用临时目录和模拟系统命令。tests/test_chain.py 和 tests/test_switch_live.py 使用真实核心和回环网络，自查站点使用本地 HTTPS 样本。tests/luci-integration.cjs 提供演示数据。完整浏览器测试另需 Playwright、Chromium 和可选的 OpenWrt LuCI 根目录。

```sh
CHROME=/path/to/chromium python3 -B tests/browser_release.py dist/iProxy-2.2.2-Preview.html
for kind in flow conn exit dns all; do node tests/standalone-dom.cjs dist/iProxy-2.2.2-Preview.html "$kind"; done
# tests/browser_windows.py is the historical 2.2.1 window regression; not a 2.2.2 acceptance test.
```

本次执行结果见 evidence/。真实 Chromium 采用离线模拟页面测试，原生画中画安全上下文受环境限制，目标设备验收尚未完成，具体边界见 Docs/Verification.md。
