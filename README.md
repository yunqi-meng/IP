# IP 检测 Pro

一个面向 Windows 的深色桌面 IP 检测工具，使用 Python + Tkinter 构建。它在原有实时 IP 监控基础上增加多源情报、批量查询、网络诊断、结果导出和配置持久化。

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## 下载

预编译的可执行文件在 [Releases](https://github.com/yunqi-meng/IP/releases)：

- `IP-Monitor-Pro.exe`：图形界面版，双击运行；或改名为 `IP检测.exe` 放进项目目录后用 `启动IP检测.bat` 启动。
- `ipcli.exe`：命令行版，用于 `--self` / `--lookup` / `--diagnostics`。

> Release 资产名用 ASCII 是因为 GitHub 会把文件名里的中文字符剥掉（`IP检测.exe` 会被存成 `IP.exe`）。

## 主要功能

- **实时公网 IP**：IPv4 归属地、运营商、ASN、时区、经纬度，以及代理 / 托管 / 移动网络标记。
- **多源自动切换**：以 HTTPS 的 `ipwho.is` 为权威主源，`ip-api.com` 仅用于补充风险标记，失败时回退到 `ipify.org`。
- **公网 IPv6**：独立检测并带指数退避，无 IPv6 网络时不会拖慢刷新周期。
- **局域网与网卡**：显示本机局域网 IP、接口名称、IPv4 / IPv6 地址和接口状态。
- **批量 IP 情报**：支持 IPv4、IPv6、域名和 URL，最多 100 个目标，并发查询并实时显示进度。
- **网络诊断**：多次 Ping、最小 / 平均 / 最大延迟、抖动、丢包率、DNS 与 HTTPS 耗时。
- **历史记录**：记录首次公网 IP 和后续变化，最多保留 100 条。
- **配置持久化**：保存刷新间隔、置顶状态、Ping 目标和自动刷新开关。
- **结果导出**：当前报告或批量结果可导出为 JSON / CSV（CSV 已做公式注入中性化）。
- **命令行模式**：不打开界面即可查询和导出，适合脚本与自动化。
- **可选离线 GeoIP**：安装 `geoip2fast` 后，可在在线数据源不可用时使用本地 GeoIP 数据；ASN 取决于所使用的数据库文件。

## 运行

### 桌面界面

直接运行：

```bat
启动IP检测.bat
```

或：

```bat
python ip_monitor.py
```

### 命令行

命令行请用**控制台版** `ipcli.exe`（图形版 `IP检测.exe` 是无控制台窗口模式，在 Windows 上不会输出任何内容）：

```bat
ipcli.exe --self
ipcli.exe --lookup "8.8.8.8 1.1.1.1 2606:4700:4700::1111"
ipcli.exe --lookup "example.com" --json --export-json result.json
ipcli.exe --diagnostics --host 223.5.5.5
ipcli.exe --self --export-csv result.csv
```

也可以用脚本方式运行：

```bat
python ip_monitor.py --self
```

`--json` 的输出固定为 UTF-8（不受 Windows 控制台代码页影响），可以直接管道给下游脚本解析。

常用参数：

- `--self`：检测当前公网 IP。
- `--lookup TARGETS`：查询批量目标，可重复传入。
- `--diagnostics`：执行网络诊断。
- `--host`：指定诊断目标。
- `--no-online`：禁用在线数据源，仅使用本地 GeoIP。
- `--https-only`：只请求 HTTPS 数据源，不使用明文 HTTP 的 `ip-api.com`（代价是没有风险标记）。
- `--workers N`：批量查询并发数，1–8，默认 4。
- `--json`：JSON 格式输出。
- `--export-json PATH` / `--export-csv PATH`：导出结果。
- `--verbose`：在标准错误输出调试日志。

**退出码**：`0` 表示至少一项查询或诊断成功；`1` 表示全部失败；`2` 表示参数组合无效（例如只给导出路径却没有任何查询操作）。

## 安装可选增强

基础功能无需第三方依赖。安装以下依赖可启用网卡详情和离线 GeoIP / ASN：

```bat
python -m pip install -r requirements.txt
```

- `psutil`：BSD-3-Clause，提供更完整的网卡信息。
- `geoip2fast`：MIT，提供纯 Python 离线 GeoIP 查询；默认数据以国家为主，如需 ASN / 城市可放置对应 `.dat.gz` 数据文件到程序目录。

未安装或加载失败时，程序会自动回退，不影响基础功能。

## 配置文件

程序会在自身目录创建：

- `ip_monitor_config.json`：界面与检测配置。
- `ip_history.json`：公网 IP 变化历史。

如果程序目录只读（例如装在 `Program Files`），会自动改存到 `%APPDATA%\IP检测Pro`。

配置文件使用原子写入（临时文件 + `fsync` + `os.replace`），进程中断或断电都不会写坏 JSON。
单个字段损坏时只回退该字段，其余配置保留。

## 数据说明

- GeoIP 结果表示网络注册或近似位置，不等同于真实物理位置。
- 代理、托管、移动网络标记仅 `ip-api.com` 提供，且该接口免费版只有明文 HTTP；因此这些标记可能被中间人篡改，身份字段（国家 / ASN / 运营商）不受影响。介意的话用 `--https-only`。
- `IPInfo` 保留了 `vpn` / `tor` 字段，但当前所有数据源都不提供这两个标记，导出结果中它们恒为空。
- 免费在线数据源可能限流或临时不可用，程序会自动尝试备用源。
- 批量查询默认最多 4 个并发，避免对免费数据源造成压力。
- DNS 解析带 5 秒超时，在线响应体限制 1 MiB，避免异常数据源拖死或撑爆程序。

## 开发与测试

```bat
python -m pytest
python -m pytest --cov
python -m ruff check .
python -m py_compile ip_core.py ip_storage.py ip_monitor.py
```

需要 Python 3.10 及以上。`pyproject.toml` 集中管理 ruff 规则与覆盖率配置。

项目结构：

```text
ip_monitor.py      桌面界面、批量情报窗口、诊断窗口、CLI 入口
ip_core.py         IP 解析、多源情报、GeoIP、Ping、DNS、网卡
ip_storage.py      配置、历史记录、JSON / CSV 导出
tests/             自动化测试（conftest.py 提供共享 Tk 根窗口）
docs/              调研与设计文档
build_tmp/         PyInstaller 配置与备份
```

## 构建 EXE

安装构建依赖后执行：

```bat
python -m pip install pyinstaller -r requirements.txt

rem 图形界面版（无控制台窗口）
python -m PyInstaller --noconfirm --clean build_tmp/IP检测.spec

rem 命令行版（带控制台，用于 --self / --lookup / --diagnostics）
python -m PyInstaller --noconfirm --clean --distpath build_tmp/dist_console build_tmp/ipcli.spec
```

产物说明：

- `dist/IP检测.exe`：图形界面版，部署到项目根目录，双击或用 `启动IP检测.bat` 启动。
- `build_tmp/dist_console/ipcli.exe`：命令行版，部署到项目根目录，CLI 模式必须用它。

`geoip2fast` 未安装时构建会自动跳过其数据文件打包，运行时回退到在线数据源。

## 开源参考

详细选型、许可证和集成决策见 [docs/open-source-research.md](docs/open-source-research.md)。

## 许可证

[MIT](LICENSE)

