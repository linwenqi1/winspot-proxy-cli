# hotspot-proxy

基于 **WinDivert 2.2 + gVisor Netstack** 的 Windows 移动热点透明代理（纯 Go / 零 CGO）。

让连接到 Windows 移动热点的手机、平板、游戏机等设备**无需配置任何客户端或手动代理**，即可将全部 TCP 与 DNS 流量透明转发至宿主机本地 SOCKS5 代理（如 Clash Verge / Mihomo / sing-box / v2ray 等），且**无需开启代理软件的 TUN 模式**。

- **前期原理验证与实机排障记录**：见 [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md)
- **第三方组件与开源许可说明**：见 [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md)

---

## 核心特性

- **纯 Go / 零 CGO**：通过 `syscall.NewLazyDLL` 直接调用官方签名版 `WinDivert.dll` + `WinDivert64.sys`，无需安装 MinGW / GCC，`CGO_ENABLED=0 go build` 一步编译。
- **开箱即用的真 `socks5h`（默认 `--dns-mode fakeip`）**：
  - 仅需宿主机**一个 SOCKS5 端口**（如 `127.0.0.1:7897`），无需额外在代理软件里开放 DNS 端口。
  - 双路径劫持传统 UDP 53（热点网关 `192.168.137.1:53` + 外部硬编码如 `8.8.8.8:53`），`A` 记录由内置 `198.19.0.0/16` Fake-IP LRU 池微秒级响应（避开 Mihomo 默认 `198.18.0.0/16`）；TCP 建连时自动还原域名并以 `ATYP=0x03`（`socks5h`）发给本地代理，彻底防 DNS 污染与泄露，完美命中上游域名分流规则。
  - `AAAA` / `HTTPS(65)` 查询返回空 `NOERROR`（NODATA），减少手机端 IPv6 与 HTTP/3 QUIC 回退延迟；罕见记录（`TXT` / `SRV` / `MX` 等）经同一 SOCKS5 端口走 DNS-over-TCP 转发。
  - 支持 **Fake-IP 持久化缓存（`fakeip-cache.json`）+ 过期 Fake-IP TLS SNI / HTTP Host 兜底嗅探**，反复重启不断流。
  - 同时兼容 `--dns-mode upstream`（转发本地代理 DNS 端口）与 `--dns-mode off`。
- **生产级用户态 TCP 协议栈**：基于 gVisor Netstack，启用 `Cubic` 拥塞控制、`RACK` 丢包检测、`SACK` 与接收窗口自动调节；自动丢弃转发层 IPv6 与 UDP 443（QUIC）迫使 App 回落 IPv4 TCP。
- **优雅退出、立刻恢复直连**：`Ctrl+C` 时优先关闭捕获句柄、向活跃连接冲刷 `TCP RST`、原子保存 Fake-IP 缓存，手机瞬间恢复热点默认直连。
- **可选 PRE-NAT 严格来源隔离（`--strict-hotspot`，本分支新增）**：通过只读 `Flag.SNIFF` 旁路句柄（Handle D）与 `flowTracker` 配对 PRE/POST 流量，严格只代理 `[ClientStartIP..ClientEndIP]` 范围内的设备，其余内核转发流量（以及启动前已建立的旧直连 TCP）原样放行。
- **引擎与入口完全解耦**：核心层 `internal/engine` 无任何 CLI/UI 依赖（暴露 `New / Start / Stop / Stats`），便于独立复用与扩展。

---

## 工作原理

整体分为 **DNS 劫持（给手机分配 Fake-IP）**、**TCP 透明转发（还原域名走 `socks5h`）**，以及开启 `--strict-hotspot` 时额外启用的 **PRE-NAT 严格来源配对旁路**：

```mermaid
flowchart TD
    Phone["热点设备 / 手机 (192.168.137.x)"]

    subgraph DNS["1. DNS 劫持闭环 (防污染)"]
        HC["Handle C: Layer.NETWORK (inbound)\n截获发往热点网关 192.168.137.1:53 的 UDP"]
        FakeDNS["内置 Fake-IP DNS\nA 记录分配 198.19.x.x (TTL=1s)\nAAAA/HTTPS 返回空 NOERROR"]
    end

    subgraph Strict["3. 严格隔离旁路 (--strict-hotspot 可选)"]
        HD["Handle D: Layer.NETWORK_FORWARD (SNIFF, +100)\n只读旁路 PRE-NAT 的 TCP SYN 与 UDP 53/443"]
        Tracker["flowTracker 配对表\n按源 IP 标记 Hotspot / Passthrough"]
    end

    subgraph TCP["2. TCP 透明代理闭环 (POST-NAT)"]
        ICS["Windows 热点 ICS NAT\nSrc 改写为宿主机出网 IP (POST-NAT)"]
        HA["Handle A: Layer.NETWORK_FORWARD\n截获宿主机出网 IP 的转发流量"]
        Pass["原样放行 (capHandle.Send)\n非热点内核转发流量直出物理网卡"]
        Drop["丢弃 IPv6 与 UDP 443 (QUIC)\n迫使 App 回落 IPv4 TCP"]
        Stack["gVisor Netstack (用户态 TCP/IP 栈)\n本地完成三次握手、拥塞控制与重组"]
        Socks["SOCKS5 / SOCKS5h 客户端\nFake-IP 反查域名 (ATYP=0x03)\n过期 Fake-IP 经 TLS SNI/Host 兜底"]
        LocalProxy["本机代理软件 (如 127.0.0.1:7897)\n按真实域名执行分流规则与远端解析"]
        HB["Handle B: Layer.NETWORK (SEND_ONLY)\n重算校验和后回注数据包"]
    end

    Phone -->|"UDP 53 (查网关 DNS)"| HC
    HC --> FakeDNS
    FakeDNS -->|"DNS 响应 (网关 OUTBOUND / 外部 INBOUND)"| HB
    HB -->|"网关 DNS 直达热点网卡"| Phone

    Phone -->|"TCP / 外部 UDP 53 / QUIC"| ICS
    Phone -.->|"PRE-NAT 只读拷贝"| HD
    HD -.-> Tracker
    ICS -->|"POST-NAT 流量"| HA
    HA -.->|"查配对/流表"| Tracker
    HA -.->|"非热点 (Passthrough)"| Pass
    HA -->|"热点 IPv6 / UDP 443"| Drop
    HA -->|"热点外部 UDP 53"| FakeDNS
    HA -->|"热点 IPv4 TCP"| Stack
    Stack --> Socks
    Socks -->|"socks5h 域名 / 纯 IP"| LocalProxy
    LocalProxy -->|"响应数据"| Stack
    Stack -->|"封装裸 IPv4 TCP 回包"| HB
    HB -->|"INBOUND 注入物理网卡"| ICS
    ICS -->|"ICS NAT 自动反向还原给手机"| Phone
```

### 以手机访问 `https://www.google.com` 为例（6 步走完）

1. **域名查询被劫持**：手机向热点网关 `192.168.137.1:53`（或硬编码的 `8.8.8.8:53`）发起 UDP 53 查询，被 **Handle C**（或 **Handle A**）截获。
2. **微秒级返回 Fake-IP**：内置 Fake-IP 池为 `www.google.com` 分配虚拟地址 `198.19.0.10`（同时记录映射并持久化到 `fakeip-cache.json`），立即构造 DNS 响应注回手机；对 `AAAA` / `HTTPS(65)` 返回空响应，让手机直接走 IPv4 TCP。
3. **Windows ICS NAT 改写**：手机向 `198.19.0.10:443` 发起 TCP `SYN`，Windows 移动热点 ICS NAT 自动将源地址从 `192.168.137.x` 改写为宿主机出网 IP（POST-NAT），准备经物理网卡发出。
4. **转发层拦截与来源判定**：**Handle A** 在 `Layer.NETWORK_FORWARD` 截住这个 POST-NAT 包；若开启了 `--strict-hotspot`，会先经 `flowTracker`（由 **Handle D** 只读旁路 PRE-NAT 维护，Fake-IP 目的段 0ns 直接命中）核验来源属于热点客户端段，非热点转发包经 `capHandle.Send` 原样放行。确认属于热点后，重算校验和送入 **gVisor Netstack**，协议栈在本地 1ms 内与手机完成三次握手。
5. **还原域名走 `socks5h`**：Netstack 查 Fake-IP 表得到 `198.19.0.10 -> www.google.com`，直接向本机代理（如 `127.0.0.1:7897`）发送 `SOCKS5 CONNECT [ATYP=0x03] www.google.com:443`。本机代理拿到真实域名后按自身规则分流并由远端解析，彻底杜绝 DNS 污染。
6. **回包借 ICS NAT 自动还原**：本机代理返回的数据经 gVisor 封装成裸 IPv4+TCP 包（`Src=198.19.0.10:443 -> Dst=<宿主机IP>:<NAT端口>`），由 **Handle B** 以 `INBOUND` 注入物理网卡，Windows ICS NAT 自动反向查表还原为 `192.168.137.x` 并交付手机。

### WinDivert 句柄分工

| 句柄 | WinDivert 层级与标志 | 负责流量 | 回包 / 放行方式 |
| --- | --- | --- | --- |
| **Handle A** | `NETWORK_FORWARD` (`DEFAULT`, `priority=0`) | 宿主机出网 IP 的 POST-NAT IPv4 TCP、外部 UDP 53、UDP 443（丢弃）、IPv6（默认丢弃；严格+Fake-IP 模式下不全局拦截） | 经 Handle B 以 **`INBOUND`** 注入物理网卡，由 ICS NAT 自动反向还原；开启 `--strict-hotspot` 时，非热点包经 `capHandle.Send` 原样放行 |
| **Handle B** | `NETWORK` (`SEND_ONLY`) | 仅用于注入 gVisor 生成的 TCP 回包与 DNS 响应包 | 统一重算校验和并串行发送 |
| **Handle C** | `NETWORK` (`DEFAULT`, `inbound`) | 热点客户端发往热点网关（`192.168.137.1:53`）的本地 UDP 53 查询 | 经 Handle B 以 **`OUTBOUND`** 注入热点网卡直达手机 |
| **Handle D** *(可选)* | `NETWORK_FORWARD` (`SNIFF`, `priority=+100`) | 仅 `--strict-hotspot` 开启；只读旁路所有非宿主机源 IP 的 PRE-NAT TCP `SYN` 与 UDP 53/443，供 `flowTracker` 判定来源是否属于热点客户端段 | 纯只读拷贝，不拦截也不重注，对转发路径零阻塞 |

> **何时需要开启 `--strict-hotspot`？**
> 常规桌面环境下，VMware NAT（用户态 `vmnat.exe`）以及大多数 WSL2 模式并不会经过 `Layer.NETWORK_FORWARD`，默认模式已足够精简；当宿主机存在其它走 Windows 内核 IP 转发 / ICS 的子网、需要按源 IP 范围做精细放行（例如只代理热点段内的部分设备），或希望保留程序启动前已建立的旧直连 TCP 不被中断时，再开启 `--strict-hotspot`。

> **为什么没有代理回环、也无需开 TUN？**
> `Layer.NETWORK_FORWARD` 只经过跨网卡转发的流量，宿主机本机进程（包括 `hotspot-cli` 与 Mihomo）自己发起的外连完全不会进入该层；同时利用 Windows 自带 ICS NAT 处理地址映射，无需创建虚拟 TUN 网卡或修改宿主机路由表。更多底层实测数据见 [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md)。

---

## 目录结构

```text
hotspot-proxy/
├── WinDivert.dll                  # 官方签名 64 位 WinDivert 2.2.2 DLL
├── WinDivert64.sys                # 官方签名 64 位 WinDivert 2.2.2 驱动
├── go.mod / go.sum
├── README.md
├── docs/
│   ├── EXPERIMENTS.md             # 前期实机实验发现与工程排障记录
│   └── THIRD_PARTY.md             # 第三方组件架构作用与开源许可说明
├── cmd/
│   └── hotspot-cli/               # 命令行入口（参数解析、信号处理、统计展示）
└── internal/
    ├── config/                    # 参数校验、CIDR 边界推导、动态 Filter 生成、权限检查
    ├── dns/                       # RFC 1035 DNS 编解码、Fake-IP LRU 持久化池、双模式处理器
    ├── engine/                    # 核心代理引擎（WinDivert 句柄调度、PRE/POST 流配对 tracker、接口追踪、统计快照）
    ├── netstack/                  # gVisor Netstack、TCP Forwarder、TLS SNI / HTTP Host 嗅探
    ├── socks5/                    # 纯 Go RFC 1928 SOCKS5 / SOCKS5h 客户端
    └── windivert/                 # 纯 Go 零 CGO WinDivert 2.2 LazyDLL 绑定与 80B 结构体对齐
```

---

## 运行前提

1. **Windows 64 位系统**，已开启系统自带 **移动热点**。
2. **管理员权限终端**（加载 WinDivert 内核驱动必需）。
3. **本机已启动 SOCKS5 代理**（如 Clash Verge 默认 `127.0.0.1:7897`、Mihomo 常见 `127.0.0.1:7890`，**建议关闭 TUN 模式**以免路由冲突）。
4. `WinDivert.dll` 与 `WinDivert64.sys` 位于编译产物 `hotspot-cli.exe` 同目录。
5. 手机连接热点后，确认手机该 Wi-Fi 的**手动代理已关闭**（设为「无」）。

---

## 编译与测试

无需安装 MinGW / GCC，直接零 CGO 编译：

```powershell
# 如直连 proxy.golang.org 超时，可先设置国内 Go 模块代理
$env:GOPROXY = "https://goproxy.cn,direct"
$env:CGO_ENABLED = "0"

# 编译可执行文件
go build -o hotspot-cli.exe ./cmd/hotspot-cli

# 运行全部单元测试与虚拟链路集成测试（无需管理员权限）
go test -v ./...
```

---

## 快速启动

在 **管理员身份运行的 PowerShell** 中执行：

```powershell
# 1. 推荐启动方式（默认开启内置 Fake-IP + socks5h，只需指定本机 SOCKS5 端口）
.\hotspot-cli.exe --socks-ip 127.0.0.1 --socks-port 7897 --stats-interval 10s

# 2. 开启 PRE-NAT 严格来源隔离（仅代理指定热点客户端段，其余内核转发流量原样放行）
.\hotspot-cli.exe --socks-ip 127.0.0.1 --socks-port 7897 --strict-hotspot --stats-interval 10s

# 3. 开启单连接与 DNS 调试日志（便于首次联调与观察域名命中）
.\hotspot-cli.exe --socks-ip 127.0.0.1 --socks-port 7897 --stats-interval 10s --debug

# 4. 改用本机上游代理 DNS（如 Mihomo 已开启 1053 DNS 监听）
.\hotspot-cli.exe --socks-port 7897 --dns-mode upstream --dns-ip 127.0.0.1 --dns-port 1053

# 5. 仅透明代理 TCP、关闭 DNS 劫持
.\hotspot-cli.exe --socks-port 7897 --dns-mode off
```

### 命令行参数一览

| 参数 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--hotspot-cidr` | string | `192.168.137.0/24` | 热点网段（IPv4 CIDR），自动计算过滤范围起止 IP |
| `--hotspot-gw` | string | `192.168.137.1` | 热点网关 IPv4 地址（必须位于网段内） |
| `--socks-ip` | string | `127.0.0.1` | 本地 SOCKS5 代理 IP |
| `--socks-port` | int | `7890` | 本地 SOCKS5 代理端口（Clash Verge 常见为 `7897`） |
| `--host-ip` | string | `""`（自动探测） | 宿主机出网 IP（POST-NAT 源地址）；留空时通过 UDP 路由探测自动获取 |
| `--dns-mode` | string | `fakeip` | DNS 策略：`fakeip`（推荐，`socks5h`）、`upstream`（转发上游 UDP DNS）、`off`（关闭） |
| `--fakeip-cidr` | string | `198.19.0.0/16` | Fake-IP 虚拟池网段（默认避开 Mihomo 的 `198.18.0.0/16`） |
| `--fakeip-cache` | string | `fakeip-cache.json` | Fake-IP 持久化缓存路径（相对程序目录；置空则不落盘） |
| `--fallback-dns` | string | `1.1.1.1:53` | `fakeip` 模式下非 `A`/`AAAA`/`HTTPS` 记录走 SOCKS5 TCP 查询的备用 DNS |
| `--dns-ip` | string | `127.0.0.1` | `upstream` 模式的上游 DNS IP |
| `--dns-port` | int | `1053` | `upstream` 模式的上游 DNS 端口 |
| `--enable-dns` | bool | `true` | 兼容开关；显式设为 `false` 等价于 `--dns-mode=off` |
| `--strict-hotspot` | bool | `false` | 严格热点隔离模式：开启只读 PRE-NAT 旁路配对（Handle D），仅代理 `[ClientStartIP..ClientEndIP]` 范围内的热点客户端，其余内核转发流量原样放行 |
| `--udp-mode` | string | `drop-quic` | UDP 策略：`drop-quic`（丢弃 UDP 443 迫使回落 TCP） |
| `--stats-interval` | duration | `30s` | 控制台打印运行统计的时间间隔 |
| `--debug` | bool | `false` | 开启单连接与 DNS 调试日志 |

---

## 实机验收与排查

### 验收检查项

1. 启动后终端提示 `SOCKS5 代理连通性探测正常`，且识别出的宿主机 IP 为连接外网的物理网卡 IP。
2. 手机连上热点后：
   - 打开 `https://ip.sb` / `https://ipinfo.io`：显示代理节点出口 IP。
   - 打开 `https://www.google.com` / `https://www.youtube.com` 与国内站点：终端 `DNS 劫持`、`池` 与 `TCP 累计(域名=...)` 同步增长，且本机代理软件连接面板直接显示真实域名。
   - 正常负载下协议栈计数 `csum=0`、`inv=0`、`回注(错=0)`。
3. 按 `Ctrl+C` 停止程序后手机立刻恢复热点直连；再次重启时日志显示 `fakeip_restored=<数量>`，无批量 `RST` 报错。
4. **（可选）验证 `--strict-hotspot` 放行效果**：假设手机 IP 为 `192.168.137.132`，先用默认 `/24` 启动确认走代理且 `配对` 增长、`超时=0`；再故意用 `--hotspot-cidr 192.168.137.0/26 --dns-mode off --strict-hotspot`（范围 `.2~.62`）将手机划出目标段，刷新 `ip.sb` 应切回宿主机直连 IP，且控制台 `放行非热点` 持续增长。

### 常见问题

- **统计持续全零（`收包=0`、`DNS 劫持=0`）**：检查手机是否因系统「Wi-Fi 助理」自动切回蜂窝网络，或该 Wi-Fi 是否仍保留了手动代理设置。
- **报 `connectex: actively refused it`**：本机代理软件未监听目标端口，请核对 `--socks-port`（例如 Clash Verge 默认 `7897`）。
- **宿主机多网卡/虚拟网卡导致自动探测 IP 偏差**：用 `ipconfig` 确认物理出网网卡 IPv4，并通过 `--host-ip <IP>` 显式指定。
- **程序被异常强杀导致网络异常**：正常情况下系统会自动回收驱动句柄恢复直连；如遇极端残留，在管理员终端执行 `sc stop WinDivert`。

---

## 演进路线

- [x] **Phase 1**：纯 Go 零 CGO WinDivert 2.2 绑定 + gVisor Netstack TCP 透明代理 + CLI 入口
- [x] **Phase 2（DNS & `socks5h`）**：热点网关 + 转发层双路径 UDP 53 劫持、内置 Fake-IP 持久化池、`ATYP=0x03` 域名透传、过期 Fake-IP SNI/Host 兜底嗅探
- [ ] **Phase 2.5（可选）**：非 53/443 的通用 UDP 流量走 SOCKS5 `UDP ASSOCIATE`（`--udp-mode socks5`）
