# iProxy

面向 iStoreOS 的轻量级代理管理与网络监控插件，内置 Mihomo 核心，提供独立 LuCI 管理界面。

## 基础信息

| 项目 | 内容 |
| --- | --- |
| 版本 | 2.2.3-r1 |
| 适用平台 | iStoreOS 24.10 系列（x86_64，opkg、LuCI、firewall4） |
| 兼容环境 | OpenWrt 24.10 系列 x86_64，满足安装依赖；本版实机升级待验证 |
| 其他架构 | ARM64、ARMv7、MIPS 等未提供安装包；apk 系统未适配 |
| 代理核心 | Mihomo v1.19.34（Linux amd64-v1） |
| 软件包 | `luci-app-iproxy` |
| 管理入口 | 服务 → iProxy（`/cgi-bin/luci/admin/services/iproxy`） |
| 协议 | iProxy 自有代码：MIT；内置第三方组件：各自原许可证 |

## 主要功能

- **订阅管理**：多订阅、自动更新、节点与策略组、订阅额度和到期时间。
- **代理链路**：公共资源池、前置 / 主线路 / 后置落地、SOCKS5、节点选择、并发测速及故障切换。
- **资源调度**：带宽与会话限额感知、共享额度及自动选路。
- **网络分流**：设备与域名规则、GeoIP / GeoSite、区域绕过、流媒体域名分类、域名嗅探。
- **连接保护**：断网保护、可选严格出口确认、IPv4 透明代理及 IPv6 外网限制。
- **DNS**：独立引导与节点解析、出口 DoH、缓存优化、质量统计与一致性诊断。
- **监控**：流量和连接分类、实时趋势、拓扑、日志、公网出口及 DNS 检测；链路就绪后自动查询出口、失败重试、节点切换记录、独立计时和实际 HTTPS 探测耗时统计。
- **小窗**：流量、连接、出口、DNS 和综合监控；独立浏览器窗口不依赖主页面，复用 LuCI 登录会话；可选画中画（受浏览器限制）。
- **网络诊断**：出口信息、网络栈与连接特征观察、一致性评分及检测覆盖率（不代表第三方识别概率）。

## 安装

在 iStore 的手动安装页面上传对应 x86_64 IPK。已安装同名 `luci-app-iproxy` 的兼容版本可覆盖升级；旧包名版本需迁移。详见 [安装说明](Docs/Installation.md)。

## 依赖与许可证

依赖 LuCI、rpcd、firewall4、nftables、匹配固件的 TPROXY 内核模块、ip-full、Python 3 和 PyYAML；完整列表见 IPK 控制信息。

iProxy 自有代码和文档采用 [MIT License](LICENSE)。独立分发的 Mihomo 核心及 MetaCubeX 规则数据保留 GPL-3.0 及适用的上游许可，不因项目采用 MIT 而改变。参见 [NOTICE](NOTICE)、[第三方 GPL 许可证](LICENSES/GPL-3.0.txt) 与 `upstream/`。
