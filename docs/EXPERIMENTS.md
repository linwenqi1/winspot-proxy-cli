# 实验发现与实机工程记录

本文档整理了项目立项前的 **WinDivert + Windows 热点 ICS NAT 底层原理实机验证**，以及正式 Go 实现阶段在真实手机热点环境下暴露并解决的关键网络栈问题。这些实证结论构成了本项目的核心架构约束。

---

## 一、前期底层机制验证

测试基准环境：Windows 64 位宿主机（物理出网网卡 `WLAN / IfIdx=6`，出网 IP `10.25.182.18`），Windows 自带移动热点（热点网卡 `WLAN 2 / IfIdx=10`，网段 `192.168.137.0/24`，网关 `192.168.137.1`），本机代理软件 TUN 模式关闭。

### 发现 1：为什么必须拦截 POST-NAT，禁止拦截 PRE-NAT

最初尝试在 `Layer.NETWORK_FORWARD` 直接丢弃源地址为热点网段 `192.168.137.2 - 192.168.137.254` 的 PRE-NAT 包（即使将 WinDivert 优先级提至 `30000`），实测发现手机依然能访问外网。

原因在于 **Windows ICS NAT 驱动在 WFP（Windows Filtering Platform）管线中先于默认 WinDivert 捕获原包**：系统 NAT 驱动会克隆原包、将源地址改写为宿主机出网 IP（`10.25.182.18`），再以异步重注入的方式放回转发层（POST-NAT）。因此仅仅丢弃 PRE-NAT 原包无法阻断真正发往物理网卡的流量，**必须拦截源地址为 `<HostIP>` 的 POST-NAT 流量**。

### 发现 2：最小拦截与反向 NAT 回注验证

通过拦截 `Layer.NETWORK_FORWARD` 上发往 `223.5.5.5:80` 且 `ip.SrcAddr == 10.25.182.18` 的 POST-NAT TCP 包，在用户态手写 TCP 三次握手（`SYN,ACK`）与 HTTP 200 响应，再通过 `Layer.NETWORK` + `Flag.SEND_ONLY` 以 **`Direction.INBOUND`** 注入原包捕获到的物理网卡索引（`IfIdx=6, SubIfIdx=0`）：

- **实测结果**：拦截成功率 **100%**，手机浏览器完整渲染本地伪造页面，真实外网未收到任何外泄包。
- **核心结论**：
  1. `NETWORK_FORWARD` 天然不包含宿主机本机进程（如 Mihomo / `hotspot-cli`）发起的外发流量，拦截 `ip.SrcAddr == <HostIP>` **不会产生代理回环**。
  2. 回包以 `INBOUND` 注入物理网卡时，Windows ICS NAT 会自动匹配 NAT 表项，把目的地址从 `<HostIP>:<NAT端口>` 反向还原为 `<手机IP>:<手机源端口>` 并转发回热点设备，无需用户态手写 NAT 映射表。

### 发现 3：全量日常流量旁路观测

在 `Layer.NETWORK_FORWARD` 开启 `SNIFF` 旁路采集手机日常网页、视频与 App 流量（累计 **PRE 3,783 包 / POST 3,755 包**，峰值约 **272 包/秒**，覆盖 `SYN(254)`、`DATA(972)`、`ACK(2191)`、`FIN(119)`、`RST(76)`、`UDP(143)`）：

| 观测指标 | 实测数据 | 工程含义 |
| --- | --- | --- |
| **各类别 POST 覆盖率** | **100.0%**（`POST无PRE = 0`） | 转发层 POST-NAT 观测完全稳定，无漏包 |
| **POST `Impostor` 标记** | **100% 为 `1`**（3,755 / 3,755） | 证实所有 POST 包均由系统 NAT 驱动克隆并重注入 |
| **PRE → POST 延迟** | 最小 `0.03 ms` / 中位 `0.14 ms` / P95 `0.46 ms` | 系统 NAT 异步重注入开销极低 |
| **网卡索引 `(IfIdx, SubIfIdx)`** | PRE 与 POST 100% 一致为 `(6, 0)` | 物理出口网卡稳定（工程中仍按流动态记录以适配多网卡） |
| **`PRE无POST` 残余包** | 仅 `FIN(4)`、`RST(21)`、`DATA(2)` | 连接关闭后 NAT 表项已回收的正常过期尾包 |

### 发现 4：WinDivert 过滤语法禁忌

在实验脚本中编写复合取反表达式 `not (ip.DstAddr >= 192.168.137.0 and ip.DstAddr <= 192.168.137.255)` 时，WinDivert 2.2 稳定报错 **`WinError 87 / ERROR_INVALID_PARAMETER`**。

- **硬约束**：动态生成 WinDivert 过滤规则时严禁出现 `not (...)`，必须展开为显式区间比较：
  `(ip.DstAddr < <NetStartIP> or ip.DstAddr > <NetEndIP>)`。
- **自动化防回归**：项目的 Go 单元测试（`internal/windivert/types_windows_test.go`）直接调用真实 `WinDivert.dll` 的 `WinDivertHelperCompileFilter` 在用户态校验所有动态生成的过滤表达式。

---

## 二、Go 正式版实机联调发现与解决方案

### 1. gVisor 握手时机与 ICS NAT 半开超时

- **现象**：初版在 `tcp.Forwarder` 回调中先向本地 SOCKS5 拨号，成功后再调用 `r.CreateEndpoint(&wq)` 回复 `SYN-ACK`。在慢节点或高并发建连场景下，手机迟迟收不到 `SYN-ACK` 反复重传，甚至导致 `performHandshake` 长时间阻塞。
- **解法**：改为标准 `tun2socks` 时序——先立即调用 `r.CreateEndpoint(&wq)` + `r.Complete(false)` 在本地 1ms 内完成三次握手（让 Windows ICS NAT 立刻将流升级为 `ESTABLISHED`，并允许手机端流水线发送 TLS `ClientHello`），再拨号 SOCKS5；若拨号失败则调用 `ep.Abort()` 立即发送 `TCP RST` 快速失败。

### 2. POST-NAT `Impostor=1` 包的校验和与协议栈参数

- **现象**：由系统 NAT 驱动克隆重注入的包或网卡校验和卸载包，可能携带未重算或标记不一致的 IP/TCP 校验和，而 gVisor 的 `Forwarder.HandlePacket` 会严格校验 `s.csumValid`，校验失败会直接静默丢弃 `SYN`。
- **解法**：
  - 转发层捕获的 IPv4 TCP 包在注入 gVisor 前**无条件调用 `WinDivertHelperCalcChecksums`**。
  - 为无线热点环境启用 **Cubic 拥塞控制** + **RACK 丢包检测** + **TCP SACK** + 窗口自动调节，MTU 设为 `1460` 规避校园网/PPPoE 路径 PMTU 黑洞，半关闭宽限期从 `5s` 放宽至 `60s` 防止误杀长下行流。
  - 周期统计直接暴露 gVisor 内部计数器（`csum / inv / retx / to / rst / q`），实测正常流量下 `csum=0, inv=0, to=0, q=0`。

### 3. 全自动 `socks5h` 与手机 DNS 缓存重启陷阱

- **实测现象**：
  - 通过双路径 UDP 53 劫持（热点网关句柄 C `OUTBOUND` 回注 + 外部硬编码句柄 A `INBOUND` 回注）配合内置 `198.19.0.0/16` Fake-IP 池，实测手机访问 `google.com` 等域名时约 90% TCP 连接以 `ATYP=0x03` 真 `socks5h` 域名直发本地 SOCKS5；同时对 `AAAA` / `HTTPS(65)` 返回空 `NOERROR` 后，手机不再发起无谓的 IPv6/QUIC 试探（实测 `丢弃 QUIC=0 IPv6=0`）。
  - 但当程序 `Ctrl+C` 退出后立刻重启第二遍时，**手机系统与 App 的 DNS 缓存会无视 `TTL=1s`**（强制缓存 60s 以上），继续拿着第一遍分配的 Fake-IP（如 `198.19.0.37`）发起 TCP 连接，导致纯内存池不认识旧 IP（触发大量 `RST`）或将旧 IP 复分配给新域名导致 TLS SNI 错位。
- **三层根治方案**：
  1. **Fake-IP 映射持久化**：自动落盘至 `fakeip-cache.json`（2 秒防抖 + 退出原子保存），重启后无缝恢复全部映射且不与旧 IP 冲突。
  2. **TLS SNI / HTTP Host 兜底嗅探**：即便缓存被删除导致遇到未知 Fake-IP，先短超时读取首包提取 TLS ClientHello SNI 或 HTTP `Host:`，直接还原真实域名走 `socks5h` 并将首包无损重放给上游。
  3. **`Ctrl+C` 退出前先冲刷 `RST`**：先关闭捕获句柄停止截流，再在回注句柄仍存活时调用 `AbortActive()` 向手机所有活跃连接发送 `TCP RST`（等待 80ms 冲刷完毕），彻底避免手机残留僵尸 Fake-IP 长连接。
