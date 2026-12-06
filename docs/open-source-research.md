# 开源 IP 检测工具调研与选型

> 调研日期：2026-12-06  
> 目标：为当前 Python / Tkinter 单文件 IP 检测工具寻找可落地的开源参考与可选依赖，避免引入过重架构。

## 结论

当前项目不适合直接合并大型 OSINT 或抓包平台，但适合吸收以下设计：

1. **多数据源自动切换**：参考 MyIP 工具箱，避免单一 API 故障导致功能不可用。
2. **GeoIP / ASN 本地离线查询**：可选集成 MIT 许可的 `geoip2fast`，无网络时仍能查询国家、ASN 和网段。
3. **批量 IP 情报**：参考 Traceintel、IP.SB 等工具，把单个 IP 查询扩展为并发批量查询。
4. **网络质量指标**：参考 multi-ping / NextTrace，将单次 Ping 扩展为延迟、抖动、丢包率。
5. **网卡信息增强**：可选集成 BSD-3-Clause 许可的 `psutil`，展示接口名称、类型和全部地址。
6. **结果可携带**：增加 JSON / CSV 导出，便于保存、分享和后续分析。

## 候选项目

| 项目 | 主要能力 | 许可证 / 约束 | 本项目采用方式 |
|---|---|---|---|
| [goxofy/ipcheck（MyIP）](https://github.com/goxofy/ipcheck) | 本机 IP、多源 IPv4/IPv6、任意 IP 信息、可用性检测 | 以仓库实际许可证为准；功能较多，不适合整体嵌入 | 参考多源检测和 IP 工具箱交互，不复用代码 |
| [nxtrace/NTrace-core（NextTrace）](https://github.com/nxtrace/NTrace-core) | 可视化路由追踪、每跳 GeoIP / ASN | GPL-3.0；整体嵌入会带来许可证传染风险 | 仅作为路由追踪功能的技术参考，不直接链接 |
| [GyulyVGC/sniffnet](https://github.com/GyulyVGC/sniffnet) | 网络流量监控、连接统计、地理信息 | MPL-2.0；Rust 桌面应用，和当前 Python 项目差异大 | 参考网卡与连接信息展示，不集成抓包引擎 |
| [rabuchaim/geoip2fast](https://github.com/rabuchaim/geoip2fast) | 纯 Python GeoIP2，支持 IPv4/IPv6、国家、城市、ASN、CIDR | MIT；Python >= 3.7；内置基础库仅含国家数据 | **可选依赖**：安装后自动启用离线 GeoIP / ASN，失败时回退在线 API |
| [romana/multi-ping](https://github.com/romana/multi-ping) | 多主机 ICMP Ping | Apache-2.0 | 参考批量与统计思路；当前仍使用系统 Ping 以保持零依赖可用 |
| [karndeepbaror/traceintel](https://github.com/karndeepbaror/traceintel) | 聚合多个 API 的 IP 情报、VPN / 服务信息 | MIT | 参考批量并发与多源结果归一化 |
| [philhagen/ip2geo](https://github.com/philhagen/ip2geo) | 批量本地 GeoIP / ASN 查询 | 仓库未明确 SPDX，未采用代码 | 作为批量查询设计参考 |
| [Bert-JanP/Open-Source-Threat-Intel-Feeds](https://github.com/Bert-JanP/Open-Source-Threat-Intel-Feeds) | 公开威胁情报源目录 | BSD-3-Clause | 后续如需离线威胁情报，可从这里选择 Feed；本期不自动下载大型黑名单 |

## 可选依赖评估

### `geoip2fast`

- PyPI：<https://pypi.org/project/geoip2fast/>
- 许可证：MIT
- 优点：纯 Python、查询快、支持 IPv4/IPv6、可离线。
- 代价：完整 City + ASN 数据库较大；默认安装包主要提供国家数据。
- 决策：作为可选增强。程序未安装该包时必须继续正常工作，不能把基础功能绑定到外部依赖。

### `psutil`

- PyPI：<https://pypi.org/project/psutil/>
- 许可证：BSD-3-Clause
- 优点：跨平台网卡枚举稳定，可显示接口名称、地址类型和接口状态。
- 决策：作为可选增强；不可用时回退到 Python 标准库 `socket.getaddrinfo()`。

### 在线数据源

| 数据源 | 用途 | 注意事项 |
|---|---|---|
| `ip-api.com` | 国家、地区、城市、ISP、ASN、代理/托管/移动网络标记 | 免费端点有频率限制，可能仅支持 HTTP；失败时自动切换 |
| `ipwho.is` | 国家、城市、经纬度、ASN、ISP、时区 | 无需密钥，作为 ip-api 的备用源 |
| `ipify.org` / `icanhazip.com` | 仅获取公网 IPv4 / IPv6 | 最后兜底，不提供归属地 |

> GeoIP 结果只表示网络注册或 Approximate 位置，不等同于真实物理位置；代理、VPN、托管标记也可能存在误报，应作为辅助信息展示。

## 本期升级范围

- 保留现有启动脚本和 EXE 入口，将网络与存储逻辑拆分为可测试模块。
- 新增批量 IP 情报窗口，支持 IPv4、IPv6 和域名输入。
- 新增多源在线查询与可选离线 GeoIP / ASN。
- 新增网络质量统计：最小 / 平均延迟、抖动、丢包率。
- 新增网卡接口详情和 JSON / CSV 导出。
- 新增配置持久化，保存刷新间隔、置顶状态和 Ping 目标。
- 增加针对输入解析、数据归一化、Ping 统计、配置和导出的自动化测试。
- 不集成抓包、路由追踪二进制、大型威胁情报 Feed 或需要 API Key 的付费服务。
