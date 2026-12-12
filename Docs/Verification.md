# iProxy 2.2.7-r1 验证记录

## 基线与变更

- 基线：2.2.6-r1 UIFix，MD5 `0ba85f69c0b16169c38f05b93bc6e716`，SHA-256 `afbf99f7ab42638f52170cbbb665185c1882c33bef9e3e7cb6df1fbe0be7069d`。
- 交付 IPK：23,690,367 字节，MD5 `73949599500e443395cc85dc491da04a`，SHA-256 `85e0423a0ed33f69fe7a9af251971e3218ac29f298cd14f32bf42968379791a2`。
- 核心：沿用已校验的 Mihomo v1.19.34 amd64-v1；SHA-256 `e1140de751b2848973350edcf0ba32d37a1a8ea5833019d8eb6af67151ed4f7a`。
- 实际安装包逐文件差异仅为 `app_meta.py`、`monitor.py`、`iproxy.js`（版本文字）、`NOTICE`，以及包元数据。核心、UCI 默认配置及 schema、防火墙、路由、依赖、安装/卸载脚本、权限和 RPC 合同均不变。

## 本次实测

| 项目 | 结果 |
| --- | --- |
| Python 后端回归 | 262 项，261 通过，1 跳过（nft/netlink 环境缺失） |
| DNS 新增专项 | 7 项通过，含关联 A/CNAME 链、截断、共享超时预算及本机真实 UDP→TCP 回环测试 |
| 真实 Mihomo 本地回环回归 | 通过（见 backend-227.log） |
| Node 前端与 RPC 合同、离线交互、五类独立小窗 | 通过 |
| Chromium 离线布局 | 5 类独立窗口 320/375/410/550px 与主面板 375/900/1600px 通过 |
| IPK 清单、权限、核心散列 | 通过 |
| 2.2.6-r1 UIFix → 2.2.7-r1 模拟覆盖 | 保留 UCI、出口确认与缓存，逐文件比对通过 |

证据：`evidence/backend-227.log`、`ui-227.log`、`browser-227.log`、`build-227.log`、`ipk-227.log`、`upgrade-227.log`。旧版验证记录不计入本次结果。

## 限制

本次只改善周期 DNS 健康检查：校验与查询相关的 IPv4 A 记录或最终可解析的 CNAME 链，并在 DNS 应答带 TC 标志时在原超时预算内通过同一本机监听器改用 TCP，保持原 DNS 出口路径。未增加专用应用分流或改变客户端证书验证。Windows 只读诊断脚本随源码交付，不在本次测试环境运行 Windows 实测。卡巴斯基与 Windows HTTPS 扫描兼容性属于排查文档，不宣称修复第三方软件。

未执行真实 iStoreOS opkg 安装、真实 nftables 转发、实际 LuCI 会话或生产网络长期稳定性验收。浏览器验证使用离线页面和模拟 RPC，不代表实机登录验收。
