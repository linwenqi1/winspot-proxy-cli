# 第三方组件与开源依赖说明

本项目坚持 **纯 Go、零 CGO、最小依赖** 原则，仅依赖少量成熟的基础设施组件。下表列出所有核心第三方依赖、内置二进制文件及其在本项目中的作用与开源许可。

---

## 依赖总览

| 组件 | 类型 | 版本 / 来源 | 许可证 | 在本项目中的作用 |
| --- | --- | --- | --- | --- |
| **WinDivert** (`WinDivert.dll` / `WinDivert64.sys`) | Windows 用户态 DLL + 签名内核驱动 | 2.2.2 ([basil00/WinDivert](https://github.com/basil00/WinDivert)) | LGPL-3.0-or-later **OR** GPL-2.0-or-later | 基于 Windows WFP 实现 `NETWORK_FORWARD` / `NETWORK` 层抓包、校验和重算与回包注入 |
| **gVisor Netstack** (`gvisor.dev/gvisor`) | Go 模块 | `v0.0.0-20261129011809-32782732de2d` ([google/gvisor](https://github.com/google/gvisor)) | Apache-2.0 | 纯 Go 用户态完整 TCP/IP 协议栈，接管热点设备的 TCP 状态机、拥塞控制与流量转发 |
| **golang.org/x/sys** (`golang.org/x/sys/windows`) | Go 模块 | `v0.50.0` ([golang/sys](https://github.com/golang/sys)) | BSD-3-Clause | 调用 Windows 安全 API（SID / Token）检查进程管理员权限 |
| **pydivert** *(仅前期实验使用)* | Python 包 | 2.x ([ffalcinelli/pydivert](https://github.com/ffalcinelli/pydivert)) | LGPL-3.0-or-later **OR** GPL-2.0-or-later | 仅用于立项前的原型验证与 NAT 抓包观测，正式 Go 程序不依赖 Python 或 pydivert |

> 其余间接 Go 依赖（如 `github.com/google/btree`、`golang.org/x/time`、`golang.org/x/exp`）均由 `gvisor.dev/gvisor` 自动引入，完整列表与校验哈希见 [go.mod](../go.mod) 与 [go.sum](../go.sum)。

---

## 核心组件详解

### 1. WinDivert 2.2（数据包拦截与注入层）

- **官方地址**：<https://reqrypt.org/windivert.html> / <https://github.com/basil00/WinDivert>
- **为什么选择它**：
  - WinDivert 是 Windows 平台上基于官方 WFP（Windows Filtering Platform）构建的成熟数据包分流驱动，自带有效内核代码签名，无需开启 Windows 测试签名模式即可加载。
  - 同时支持 `NETWORK_FORWARD`（转发层捕获热点 POST-NAT 流量）与 `NETWORK`（本地层捕获热点网关 DNS 与 `SEND_ONLY` 注入回包）。
- **本项目的集成方式（纯 Go / 零 CGO）**：
  - 不使用 CGO，也不依赖 MinGW / GCC；通过 Go 标准库 `syscall.NewLazyDLL` 直接动态加载同目录下的 `WinDivert.dll`（驱动会自动加载同目录的 `WinDivert64.sys`）。
  - 在 `internal/windivert/types_windows.go` 中手工精确对齐了 64 位 WinDivert 2.2 的 80 字节 `WINDIVERT_ADDRESS` 结构体布局，并通过单元测试断言 `unsafe.Sizeof(Address{}) == 80` 及所有字段偏移。
- **许可说明**：
  - 本仓库内置的 `WinDivert.dll` 与 `WinDivert64.sys` 为未修改的官方签名发行二进制文件（2.2.2）。
  - WinDivert 采用 **LGPLv3 或 GPLv2 双重许可**。由于本项目通过运行时动态加载 `WinDivert.dll`（而非静态链接），使用者可随时自行替换官方发布的兼容版本 `WinDivert.dll` / `WinDivert64.sys`。二次分发时请保留 WinDivert 的版权与许可证声明。

### 2. gVisor Netstack（用户态 TCP/IP 协议栈）

- **官方地址**：<https://github.com/google/gvisor>（包路径 `gvisor.dev/gvisor/pkg/tcpip`）
- **为什么选择它**：
  - 手机并发访问网页、短视频和 App 时会同时维持数十上百条 TCP 连接，涉及窗口滑动、SACK、乱序重组、丢包重传、拥塞控制与半关闭状态机；手写简化 TCP 状态机在真实无线环境下极易卡死。
  - gVisor Netstack 是 Google 开源的生产级纯 Go 用户态协议栈（同时被 `tun2socks`、`sing-box`、`mihomo` 等广泛采用），通过 `channel.Endpoint` 即可直接收发裸 IPv4 字节流。
- **本项目启用的关键特性**（见 `internal/netstack/stack.go`）：
  - `PromiscuousMode` + `Spoofing`：允许协议栈以任意目标 IPv4（包括真实公网 IP 与 `198.19.0.0/16` Fake-IP）响应手机的 TCP 连接。
  - `TCPSACKEnabled` + `CongestionControlOption("cubic")` + `TCPRecovery(TCPRACKLossDetection)` + `TCPModerateReceiveBufferOption`：针对 Wi-Fi 热点无线抖动场景优化吞吐与稳定性。
  - `tcp.NewForwarder` + `gonet.TCPConn`：将裸 IP 流无缝桥接为标准 `net.Conn`，转发至本地 SOCKS5 / `socks5h`。

### 3. golang.org/x/sys/windows

- **官方地址**：<https://pkg.go.dev/golang.org/x/sys/windows>
- **作用**：提供标准 Go 官方维护的 Windows 系统调用封装，本项目仅用于 `internal/config/admin_windows.go` 中的 `AllocateAndInitializeSid` 与 `Token.IsMember`（以微软官方推荐方式检测当前进程是否具备 UAC 提权后的管理员权限）。

### 4. 纯 Go 自研零依赖模块

为了保持体积精简与零外部协议依赖，以下组件均采用 Go 标准库直接实现：
- **RFC 1928 SOCKS5 / SOCKS5h 客户端**（`internal/socks5`）：支持 IPv4、IPv6 及 `ATYP=0x03` 域名 `CONNECT`。
- **RFC 1035 DNS 报文解析与合成 + Fake-IP LRU 持久化池**（`internal/dns`）：支持 `A` 合成、`AAAA`/`HTTPS` 空响应、DNS-over-TCP over SOCKS5 回退以及 JSON 原子持久化。
- **TLS ClientHello SNI 与 HTTP Host 嗅探器**（`internal/netstack/sniff.go`）：用于极端缓存失效场景下的过期 Fake-IP 自动恢复。
