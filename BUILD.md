# iProxy 2.2.9-r1 构建与回归

在 Linux x86_64 上使用 Python 3.11 或更新版本、PyYAML、OpenSSL 命令行及 Node.js 20 或更新版本。源码包包含上游源码与许可证。构建脚本接受 SHA-256 匹配的 Mihomo v1.19.34 amd64-v1 ELF 或官方 gzip。下例从同时交付的 IPK 提取核心，所有命令都在本版源码目录下执行。

```sh
set -eu
mkdir -p dist
tar -xzOf /path/to/iProxy_2.2.8-r1_x86_64.ipk ./data.tar.gz | tar -xzO ./usr/libexec/iproxy/mihomo >dist/mihomo
chmod 755 dist/mihomo
CORE="$PWD/dist/mihomo"
python3 -B build.py "$CORE" dist
python3 -B tests/verify_ipk.py dist/iProxy_2.2.9-r1_x86_64.ipk
M_CORE="$CORE" python3 -B -m unittest discover -s tests -p 'test_*.py' -v
PREVIEW=dist/iProxy-2.2.9-Preview.html
python3 -B tests/preview.py "$PREVIEW"
node tests/luci-smoke.cjs --contract
node tests/privacy-score.cjs
node tests/preview-dom.cjs "$PREVIEW"
for kind in flow conn exit dns all; do node tests/standalone-dom.cjs "$PREVIEW" "$kind"; done
```

如有上一版原包，可对比安装清单和配置覆盖行为。此脚本校验 2.2.8-r1 原包版本、核心与安装清单。不同环境中的 gzip 头或压缩库版本可能改变重建散列。

```sh
python3 -B tests/upgrade_same_package.py /path/to/iProxy_2.2.8-r1_x86_64.ipk dist/iProxy_2.2.9-r1_x86_64.ipk
```

测试使用临时目录与回环网络。test_supervisor_224.py 组合真实核心、SOCKS、HTTPS、DNS 和模拟防火墙。test_hotapply.py 覆盖策略切换及 DoH 连接。test_recheck_224.py 和 test_ipinfo_224.py 覆盖并发时序、地址确认和地理数据。测试不能取代目标系统的 opkg、nftables 和 LuCI 联调。

tests/browser_223.py 保留上版浏览器专项用例，运行需要 Playwright 和 Chromium。tests/luci-integration.cjs 的实浏览器集成流程还需要带 LuCI 的 OpenWrt 文件系统。tools/migrate-r7.py 与 tests/rehearse.py 是旧版迁移工具，不用于当前 2.x 同名升级。


## 稳定性对照

tests/test_renewal_225.py 涵盖短时故障、保护、重试和元数据来源。tests/test_stability_225.py 覆盖 HTTP 正文分片、并发、时效和单会话调度。tests/test_probe_225.py 组合真实回环代理、正常与故障节点，核查测速后既有连接仍在。test_supervisor_224.py 中的真实核心用例同时检查本地模拟的 IPinfo 及首次失败后复检成功。

下面两条命令对两个版本回放相同的模拟事件，每个版本各启动一个独立 Python 进程。参数使用已解压且可信的对应版本源码根目录。

```sh
python3 -B tests/compare_supervisor.py /path/to/iProxy-2.2.4-r1
python3 -B tests/compare_supervisor.py .
```

2.2.6 新增 tests/test_lanaccess.py，验证局域网 IPv4 例外的路由边界、设备策略、DNS 保留及锁定开关。实际 nft 转发仍需目标设备验收。

同版本界面修正版新增 `tests/browser_layout_226.py`：在实际 Chromium 的离线文档中核对按钮位置和汇总字体；需 Playwright 和 Chromium。

```sh
python3 -B tests/browser_layout_226.py "$PREVIEW"
```

2.2.7 新增 `tests/test_dns_health_wire.py`，覆盖 DNS 问题匹配、关联 A 记录、CNAME 循环、截断后本机 TCP 重试与共享超时预算。

2.2.8 新增 `tests/test_monitor_228.py`、直连容量回归及备用站监督器测试。可使用 `python3 -B tests/browser_228.py "$PREVIEW"` 检查离线模拟连接筛选和缓存维护。

## 2.2.9 本轮验证

运行 `python3 -B -m unittest discover -s tests -p 'test_*.py'` 和 `python3 -B tests/browser_229.py "$PREVIEW"`。源码归档不包含已编译核心，必须从可信的 2.2.8-r1 IPK 提取，或提供构建脚本指定的官方 gzip；构建脚本会验证 SHA-256，不允许替代核心。
