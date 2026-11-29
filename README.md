# hotspot-proxy

基于 **WinDivert 2.2 + gVisor Netstack** 的 Windows 移动热点透明代理（纯 Go / 零 CGO）。

在 Windows `NETWORK_FORWARD` 层拦截移动热点经 ICS NAT 改写后的 **POST-NAT** 流量，由用户态 gVisor TCP/IP 协议栈接管并转发至本地 SOCKS5 代理（如 Mihomo / Clash / v2ray 等），回包通过 `NETWORK` 层以 `INBOUND` 注入物理网卡，由 Windows ICS NAT 自动反向还原给热点设备。

> 架构设计上，核心引擎 (`internal/engine`) 与命令行入口 (`cmd/hotspot-cli`) 完全解耦，后续 Phase 3 托盘程序 (`cmd/hotspot-tray`) 将直接复用同一套引擎。

---

## 当前版本状态（Phase 1 MVP）

- **已支持**：
  - 纯 Go 零 CGO 调用签名版 `WinDivert.dll` + `WinDivert64.sys`
  - 动态计算热点 CIDR 网段边界与 WinDivert 过滤表达式（无硬编码网段/端口）
  - IPv4 TCP 透明代理至本地 SOCKS5（无认证 `CONNECT`），拨号失败立即回 `RST`
  - 自动丢弃转发层 IPv6 与 UDP 443（QUIC），迫使手机 App 回落 IPv4 TCP
  - 定时输出活跃连接数、累计上下行流量与丢弃计数
  - `Ctrl+C` 优雅退出，优先关闭捕获句柄，热点设备立刻恢复默认直连
- **Phase 2 规划（当前未启用）**：
  - `--enable-dns`：劫持热点网关 UDP 53 与外部硬编码 UDP 53 转发至上游代理 DNS（解决 DNS 污染）
  - `--udp-mode socks5`：非 53/443 的 UDP 流量走 SOCKS5 `UDP ASSOCIATE`
- **Phase 3 规划**：
  - `cmd/hotspot-tray` Windows 系统托盘界面与配置持久化

---

## 运行前提

1. **Windows 64 位系统**，且已开启系统自带的 **移动热点**。
2. **管理员权限终端**（WinDivert 内核驱动加载需要管理员权限）。
3. **本机已启动 SOCKS5 代理**（例如 Mihomo / Clash 监听在 `127.0.0.1:7890`，**建议关闭 TUN 模式**以免路由冲突）。
4. `WinDivert.dll` 与 `WinDivert64.sys` 与 `hotspot-cli.exe` 位于同一目录（当前目录已内置签名版 WinDivert 2.2）。

---

## 编译与测试

无需安装 MinGW / GCC，直接使用纯 Go 零 CGO 编译：

```powershell
cd D:\workspace\windivert-lab\hotspot-proxy

# 如直连 proxy.golang.org 超时，可先设置国内代理
$env:GOPROXY = "https://goproxy.cn,direct"
$env:CGO_ENABLED = "0"

# 编译可执行文件
go build -o hotspot-cli.exe ./cmd/hotspot-cli

# 运行全部单元测试与虚拟链路集成测试（无需管理员权限）
go test -v ./...
```

---

## 启动与命令行参数

在 **管理员身份运行的 PowerShell** 中执行：

```powershell
cd D:\workspace\windivert-lab\hotspot-proxy

# 1. 最简启动（默认热点网段 192.168.137.0/24，自动探测宿主机出网 IP）
.\hotspot-cli.exe --socks-ip 127.0.0.1 --socks-port 7890

# 2. 首次联调推荐：开启单连接调试日志，每 10 秒打印一次统计
.\hotspot-cli.exe --socks-ip 127.0.0.1 --socks-port 7890 --stats-interval 10s --debug

# 3. 自定义热点网段、网关与宿主机出网 IP
.\hotspot-cli.exe `
  --hotspot-cidr 192.168.137.0/24 `
  --hotspot-gw 192.168.137.1 `
  --socks-ip 127.0.0.1 `
  --socks-port 7891 `
  --host-ip 10.25.182.18
```

### 参数一览

| 参数 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--hotspot-cidr` | string | `192.168.137.0/24` | 热点网段（IPv4 CIDR），自动计算过滤范围起止 IP |
| `--hotspot-gw` | string | `192.168.137.1` | 热点网关 IPv4 地址（必须位于网段内） |
| `--socks-ip` | string | `127.0.0.1` | 本地 SOCKS5 代理 IP |
| `--socks-port` | int | `7890` | 本地 SOCKS5 代理端口（`1-65535`） |
| `--host-ip` | string | `""`（自动探测） | 宿主机出网 IP（POST-NAT 源地址）；留空时通过 UDP 探测自动获取 |
| `--udp-mode` | string | `drop-quic` | UDP 策略：`drop-quic`（丢弃 UDP 443）或 `socks5`（Phase 2 启用） |
| `--stats-interval` | duration | `30s` | 控制台打印运行统计的时间间隔 |
| `--debug` | bool | `false` | 开启单连接调试日志（打印新连接、关闭、SOCKS5 失败等） |
| `--enable-dns` | bool | `false` | *(Phase 2 预留)* 启用 DNS 劫持 |
| `--dns-ip` | string | `127.0.0.1` | *(Phase 2 预留)* 上游代理 DNS IP |
| `--dns-port` | int | `1053` | *(Phase 2 预留)* 上游代理 DNS 端口 |

---

## 实机验收步骤

1. 电脑开启 Windows 移动热点，启动本地 SOCKS5 代理（确认关闭 TUN 模式），记下 SOCKS5 端口（如 `7890`）。
2. 手机连接电脑热点。
3. 在管理员 PowerShell 启动：
   ```powershell
   .\hotspot-cli.exe --socks-ip 127.0.0.1 --socks-port 7890 --stats-interval 10s --debug
   ```
   确认终端输出：
   - `SOCKS5 代理连通性探测正常`
   - 宿主机出网 IP 识别正确（应为电脑连接外网的物理网卡 IP，而非 `192.168.137.1`）
4. **出口验证**：手机浏览器访问 `https://ip.sb` 或 `https://ipinfo.io`，确认显示的公网 IP 已变为本机 SOCKS5 节点 IP，同时控制台可见 `TCP 活跃/累计` 与上下行流量增长。
5. **稳定性验证**：手机连续刷视频与网页 3 分钟，观察连接是否流畅、无明显卡死或大量 `回注错误`。
6. **优雅退出验证**：在终端按 `Ctrl+C`，确认程序打印 `[最终统计]` 并退出，手机立刻恢复热点直连不断网。

---

## Phase 1 的 DNS 说明（重要）

**Phase 1 默认不劫持传统 UDP 53 DNS**（该功能属于 Phase 2 的 `--enable-dns`），实机测试时请注意以下行为差异：

1. **未被 DNS 污染的域名（如 `ip.sb`、`ipinfo.io`、普通站点）**：
   - 手机发送的 UDP 53 查询直接走 Windows ICS 默认 DNS 正常解析出真实 IPv4 地址。
   - 随后手机发起的 TCP 连接会被 Phase 1 完整拦截并走 SOCKS5 代理，因此 **`ip.sb` / `ipinfo.io` 可直接验证代理出口生效**。
2. **已被 DNS 污染的海外域名（如 `google.com`、`youtube.com` 等）**：
   - 由于 Phase 1 尚未劫持 UDP 53，手机可能拿到被污染的假 IP，导致发给 SOCKS5 的目标是假 IP。
   - **在 Phase 2 完成前，如需测试这类域名，可用以下任一临时方式**：
     - **方式 A（推荐）**：在手机系统设置中开启 **私人 DNS（DoT，走 TCP 853）**（如 `dns.google` / `one.one.one.one`），或在手机浏览器中开启 **DoH（走 TCP 443）**。因为 TCP 853 和 TCP 443 均会被 Phase 1 透明代理至 SOCKS5，DNS 请求会自动通过代理防污染。
     - **方式 B**：在本地 Mihomo 中开启域名嗅探（`sniffer.enable: true`、`parse-pure-ip: true`），由代理核心根据 TLS SNI / HTTP Host 自动纠正目标域名。

---

## 常见问题排查

- **启动提示 `权限不足：请以管理员身份运行本程序`**
  - 请右键 PowerShell / Windows Terminal 选择「以管理员身份运行」。
- **启动提示 `SOCKS5 代理连通性探测失败`**
  - 请确认本机代理软件已启动，且 `--socks-ip` / `--socks-port` 与代理软件中的 SOCKS5 / Mixed 监听端口一致。
- **自动探测的宿主机 IP 不正确（例如多网卡或虚拟网卡干扰）**
  - 使用 `ipconfig` 查看电脑实际连外网的网卡 IPv4 地址，并通过 `--host-ip <你的出网IP>` 手动指定。
- **手机打开网页很慢或部分 App 走 QUIC 失败**
  - Phase 1 会主动丢弃 UDP 443（QUIC）和 IPv6 以迫使 App 回落 IPv4 TCP，可在控制台统计中观察 `丢弃 QUIC`、`IPv6` 计数是否递增。
- **如果程序被异常强杀导致断网怎么办？**
  - WinDivert 驱动在进程退出时由操作系统自动关闭内核句柄并释放过滤规则，热点流量会自动恢复直连；如遇极端异常，可在管理员终端执行 `sc stop WinDivert`。
