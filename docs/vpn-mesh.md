# 服务端组网与客户端 P2P

sgate 支持静态服务端全互联、跨服务端客户端转发、按需客户端加密直连。默认关闭这些扩展，旧配置继续使用原有单服务器中转。这是基于 TUN 的 IPv4 三层虚拟内网，支持 ICMP/TCP/UDP，不承载 ARP、DHCP、以太网广播或 VLAN 标签。服务端支持 Linux/macOS。

<a id="ice-stun-turn"></a>

## ICE、STUN、TURN 与路径选择

Web 管理页的「VPN 参数 → P2P 与 ICE」、TURN 分类以及客户端向导的 ICE 策略旁提供「了解 ICE / STUN / TURN」链接。点击打开本地说明弹窗，使用「关闭说明」或 Escape 返回原表单；阅读不保存配置、不发起网络探测。

**ICE**（Interactive Connectivity Establishment，交互式连接建立）协调双方寻找可通信路径。标准 ICE 依据 [RFC 8445](https://www.rfc-editor.org/rfc/rfc8445) 收集候选地址、通过控制连接交换候选、执行带认证的 STUN 双向检查，然后按优先级和检查结果选定候选对。连通性通过不等于带宽最优，也不保证 NAT 一定能够穿透。

| 候选类型 | 地址来源及用途 |
|---|---|
| host | 本机物理网卡地址，可用于同局域网或公网直接可达场景 |
| server-reflexive（srflx） | 通过 STUN 得到的 NAT 公网映射地址 |
| peer-reflexive（prflx） | 在双方连通性检查过程中发现的映射地址 |
| relay | TURN 分配的中继地址；选中后由 TURN 转发业务数据 |

**STUN** 负责地址发现和连通性探测，直连后的业务流量不经过 STUN 服务。**TURN** 提供实际中继，需要可用服务、凭据和正确放行的中继端口；当前 sgate 的 TURN 中继路径中，业务仍经端到端 QUIC 加密，TURN 无法解密其业务内容。VPN 虚拟 IP 属于覆盖网，不能作为外层公网候选。

先区分两个配置项：

| 配置项和值 | 行为 |
|---|---|
| `vpn-peer-mode = relay` | 不尝试客户端 P2P，使用 VPN 服务端中转 |
| `vpn-peer-mode = auto` | 尝试客户端 P2P；路径失败或失效时回退原 VPN 服务端中转 |
| `vpn-ice-policy = all` | 使用标准 ICE，允许 host、srflx、prflx 和已配置的 TURN relay 候选 |
| `vpn-ice-policy = relay` | ICE 仅使用 TURN relay 候选，不尝试客户端直连 |
| `vpn-ice-policy = legacy` | 使用旧版打洞机制，供兼容旧版部署 |

ICE 策略在尝试 P2P 时使用，不能替代 `vpn-peer-mode = auto`。`all` 不自动创建 TURN 服务，候选收集结果取决于网络和实际服务配置；通过 `vpn-ice-servers-file` 配置可访问的 STUN/TURN 地址、TURN 用户名和凭据。两端在同一局域网时，也可以只依靠可达的 host 候选建立直连。

数据路径可能是「客户端 A → 客户端 B」的直连、「客户端 A → TURN → 客户端 B」的 TURN 中继，或原有「客户端 A → VPN 服务端 → 客户端 B」的服务端中转。跨服务端时，最后一种路径还包括服务节点间的组网链路。自动回退要求原 VPN 会话和转发路径仍然可用；客户端互访须由 `vpn-allow-client-to-client` 授权。服务节点之间的 `vpn-mesh-*` 直接连接和 A → C → B 中继不由客户端 ICE 策略控制。

## 服务端配置

在「VPN 参数 → 服务节点组网」打开「开启服务节点组网」，填写节点 ID 和成员表；监听地址位于「组网监听」，认证文件位于「组网证书」。每项显示真实默认值，未设置的部署信息提供示例占位，示例不会自动写入配置或创建证书。保存后应用配置或重启 VPN 生效；关闭开关会保留已有节点、成员表和证书路径。

| 配置项 | 默认值 | 说明 / 示例 |
|---|---|---|
| `vpn-mesh-enabled` | `false` | 显式开启或关闭组网；旧配置省略此项时仍按节点 ID 是否非空决定 |
| `vpn-mesh-node-id` | 未设置 | 启用时必填且节点间唯一，例如 `server-a`，必须匹配证书 DNS SAN |
| `vpn-mesh-members-file` | 未设置 | 必须提供真实成员表，例如 `mesh-members.json` |
| `vpn-mesh-listen` | `0.0.0.0:8447` | QUIC 监听 |
| `vpn-mesh-udp-listen` | 未设置 | 默认关闭 UDP/DTLS 监听，示例 `0.0.0.0:8448` |
| `vpn-mesh-tcp-listen` | 未设置 | 默认关闭 TCP/WSS 监听，示例 `0.0.0.0:8447` |
| `vpn-mesh-ca` | `mesh-default/mesh-ca.pem` | 内置测试 CA；正式部署替换为自己的 CA |
| `vpn-mesh-cert` | `mesh-default/server-a.pem` | 默认 server-a 测试证书，必须匹配节点 ID |
| `vpn-mesh-key` | `mesh-default/server-a.key` | 默认公开测试私钥，正式部署须替换 |

新模板显式设置 `vpn-mesh-enabled = false`。升级旧配置时，不会自动写入关闭开关；原来通过节点 ID 启用的组网保持原有行为。显式设置开关后以开关为准；命令行同名选项仍优先于文件。启用时须配置有效成员表和匹配的证书文件，且至少保留一种组网监听。

### 文件上传与在线管理

成员表 `vpn-mesh-members-file` 和 TURN 账号文件 `vpn-turn-accounts-file` 都支持「上传文件」和「在线创建 / 编辑」。成员编辑器可添加、删除和修改节点 ID、VPN IP、客户端地址池、多个外层端点及中继开关；TURN 编辑器可添加、删除账号、更新密码。原 TURN 密码不返回浏览器，已有账号留空保留原密码，新增密码须为 12～1024 字节。

上传和「保存文件」立即写入文件；未配置文件时会在配置目录创建随机名称、权限受限的新文件，并把新路径填入参数草稿，之后还需保存路径并应用或重启 VPN。已经修改但未保存的路径须先保存再在线编辑。保存使用文件版本校验，遇到并发修改会拒绝覆盖；错误不会清空当前编辑内容。成员表只写当前节点，不会自动同步到其它节点。启用时仍会检查证书身份、VPN 网段和成员表是否一致。

`vpn-mesh-ca`、`vpn-mesh-cert`、`vpn-mesh-key` 支持上传替换和填写自定义路径。Unix 安装包附带一套共用测试 CA 证书和 server-a/server-b/server-c 三套独立的 ECDSA P-256 节点证书、私钥，不包含 CA 私钥。安装到 `conf/mesh-default`，升级时若此目录已存在则完整保留，避免混入不匹配的 CA/私钥。默认指向 server-a；其它节点应分别使用 `mesh-default/server-b.pem` / `server-b.key` 等路径并设置匹配的节点 ID。

这套测试私钥随源码和安装包公开，只适合临时测试。正式部署须替换为自己的 CA 和各节点独立私钥。组网仍默认关闭，安装程序不自动启动服务或打开组网。

### TURN 默认值与示例

| 配置项 | 真实默认值 | 可填写示例 |
|---|---|---|
| `vpn-turn-listen` | 未设置，关闭 UDP 监听 | `0.0.0.0:3478` |
| `vpn-turn-tcp-listen` | 未设置，关闭 TCP 监听 | `0.0.0.0:3478` |
| `vpn-turn-tls-listen` | 未设置，关闭 TLS 监听 | `0.0.0.0:5349` |
| `vpn-turn-public-ip` | 未设置 | 本节点可达公网 IPv4；`203.0.113.10` 仅为文档示例 |
| `vpn-turn-realm` | `sgate` | 认证域 |
| `vpn-turn-accounts-file` | 未设置 | `turn-accounts.json`，可上传或在线创建 |
| `vpn-turn-min-port` / `vpn-turn-max-port` | `49152` / `65535` | 放行相应 UDP 中继端口 |

界面会显示这些默认值和示例；示例不会自动启用 TURN，也不会猜测本机公网 IP。启用任意 TURN 监听前，需配置实际公网 IP、有效账号文件；TLS 监听还需可用的 VPN 证书和私钥。

TURN 账号文件格式如下，示例密码必须替换：

```json
{"users":{"alice":"replace-with-your-password"}}
```

所有节点配置一致的 `vpn-network` 和成员表，各节点使用独立证书及固定内网 IP。客户端池不能互相重叠，也不能包含任意服务器的节点 IP。

```json
[
  {"id":"server-a","ip":"10.77.0.1","pool":"10.77.16.0/24","endpoint":"192.0.2.10:8447"},
  {"id":"server-b","ip":"10.77.0.2","pool":"10.77.17.0/24","endpoint":"198.51.100.20:8447"},
  {"id":"server-c","ip":"10.77.0.3","pool":"10.77.18.0/24","endpoint":"203.0.113.30:8447"}
]
```

公网示例地址必须替换成实际可达地址。`endpoint` 使用虚拟网段之外的 IPv4 字面量及端口。兼容原有 `IP:port`（QUIC），也可写 `quic://IP:port`、`udp://IP:port`、`tcp://IP:port`、`wss://IP:port/mesh`。TCP 始终使用 TLS，UDP 使用节点证书双向认证的 DTLS。节点 ID 为小写 DNS 名字格式；节点证书必须恰好有该 ID 一个 DNS SAN，由组网 CA 签发，同时具有 `serverAuth` 和 `clientAuth` 用途。各节点只部署自身私钥，CA 私钥不部署到业务节点。

服务端 A 集成配置：

```ini
vpn-mode = only
vpn-network = 10.77.0.0/16
vpn-mtu = 1280
vpn-quic-listen = 0.0.0.0:8444
vpn-tls-cert = /etc/sgate/vpn-server.pem
vpn-tls-key = /etc/sgate/vpn-server.key
vpn-key-file = /etc/sgate/vpn.key

vpn-mesh-enabled = true
vpn-mesh-node-id = server-a
vpn-mesh-listen = 0.0.0.0:8447
vpn-mesh-members-file = mesh-members.json
vpn-mesh-ca = mesh-ca.pem
vpn-mesh-cert = server-a.pem
vpn-mesh-key = server-a.key
vpn-internet-egress = false

vpn-allow-client-to-client = true
vpn-peer-listen = 0.0.0.0:8446
```

B、C 换成各自 ID 和证书，成员表保持一致。`vpn-mesh-*` 文件的相对路径按主配置目录解析。组网证书与客户端接入的 `vpn-tls-*` 是两套独立配置。

放行组网 UDP 8447、可选 P2P 地址发现 UDP 8446 及原有 VPN 接入端口。QUIC VPN、原生 UDP VPN、mesh、P2P rendezvous 不能共用 UDP 端口。服务端按 ID 顺序确定连接发起方，每对节点一条加密连接；无客户端时也会主动组网。四种传输均验证专用 CA、唯一节点 DNS SAN 和静态成员授权。

可同时启用多个独立监听：

```ini
vpn-mesh-listen = 0.0.0.0:8447
vpn-mesh-udp-listen = 0.0.0.0:8448
vpn-mesh-tcp-listen = 0.0.0.0:8447
```

QUIC 和 UDP 不能共用 UDP 端口。TCP 与 WSS 共用 mesh TLS 监听及 `/mesh` 路径；它与客户端接入、TURN TCP/TLS 必须使用不同的 TCP 端口。UDP 8447 与 TCP 8447 可以并存。只使用 UDP 或 TCP/WSS 时，将 `vpn-mesh-listen` 显式置空。独立命令行去掉上述选项的 `vpn-` 前缀。

成员可用有序列表配置备用传输（最多 8 个端点）；每个节点应发布自己实际启用的监听：

```json
{"id":"server-b","ip":"10.77.0.2","pool":"10.77.17.0/24",
 "endpoints":["quic://198.51.100.20:8447","udp://198.51.100.20:8448",
              "wss://198.51.100.20:8447/mesh","tcp://198.51.100.20:8447"]}
```

若同时提供 `endpoint`，先尝试该项，再尝试 `endpoints`。每个端点握手最多 8 秒；失败继续尝试下一项，一轮均失败时以 250ms 至 10s 的抖动退避重试，已建立会话断开后重置退避。新节点还会协商每 5 秒发送一次控制心跳；连续 30 秒收不到控制消息便关闭会话并重连，避免 TCP 黑洞连接一直挂起。与旧节点连接时不启用该扩展。备用列表用于连接失败后的恢复，尚不根据吞吐主动切换服务端传输。客户端的直连质量选路和失败自动回退中转继续独立运行。

TCP/WSS 数据以完整 IP 记录传送，避免叠加 VPN 分片重组超时；发送队列最多批量排出 16 包，可靠链路按 TLS 批大小限制，UDP 组网按最多 16 个 DTLS 业务记录批量写入，接收解码直接同步交付，避免额外逐包复制和通道跳转；接收后批量写入支持批处理的 TUN。批处理只取已经就绪的数据，不等待凑批。QUIC 组网保持原有报文格式；P2P 与旧节点仍使用原报文格式。TCP/WSS 在丢包时仍受外层 TCP 队头阻塞影响，宜优先使用可达的 UDP/QUIC。

## 路由与权限

`vpn-internet-egress=false` 时，自动网络配置只设置节点地址、TUN MTU 和虚拟网段路由，不改默认路由、DNS、系统转发或 NAT。客户端发往虚拟网段之外的数据被丢弃。服务器公网业务仍走原有网络；访问虚拟 IP 才进入 sgate。

公网服务需监听公网地址或通配地址；内部服务可以仅监听节点内网 IP。虚拟网段不得覆盖已有物理网络及公网业务来源地址，系统防火墙也需允许相应 TUN 业务端口。

如需同时为接入客户端提供互联网出口，设置 `vpn-internet-egress=true` 复用原有服务端转发/NAT；服务器自身默认路由仍不改变。

| 通信关系 | 路径 |
|---|---|
| 服务端 A → B | A TUN → A-B 加密连接 → B TUN |
| A 下客户端 X → 服务端 B | X → A → B |
| A 下客户端 X → B 下客户端 Y，无直连 | X → A → B → Y |
| 客户端 X ↔ Y，已建立直连 | X ↔ Y |

虚拟内网转发不做 SNAT，保留内层源 IP。`vpn-allow-client-to-client` 控制同服务器及跨服务器的客户端互访；跨服务器互访要求双方服务器均开启。该开关不阻断服务端互访，也不阻断客户端访问服务端节点 IP。客户端访问服务器侧其他私网仍受 `vpn-allow-private` 约束，且需要启用出口能力。

每个内层报文都校验源地址归属：mTLS 成员只能代表自身节点 IP 及静态分配的客户端池发包。普通节点只接收本机应用及本机已认证客户端的流量；显式授权的中继节点还可转发给另一直接相连的服务节点。

## 服务节点两跳中继

在所有节点一致的成员表中，为允许转发的 C 增加 `"relay": true`：

```json
{"id":"server-c","ip":"10.77.0.3","pool":"10.77.18.0/24",
 "endpoint":"tcp://203.0.113.30:8447","relay":true}
```

默认优先 A→B 的直连；断开后，若 A→C 仍在线且 C 通告自己与 B 的直连仍可用，自动使用 A→C→B。TCP、UDP、WSS、QUIC 可以混合组成该路径。直连恢复后自动回到 A→B，客户端无需重建主 VPN 会话。状态返回 `next_hop` 和 `hops`，管理页面显示中继节点。

节点每 5 秒通告一次在线直连邻居，断链时也立即更新。转发表以不可变快照原子替换，逐包查下一跳不加互斥锁。只允许一个中间节点；C 必须直接连接目标，不能再次转给另一个中继，所以即使拓扑通告暂时过期也不会产生转发环路。C 对 IPv4 TTL 减一并更新校验和，TTL 不足则丢弃。源地址保持不变。

P2P 授权、ICE 信令及撤销消息也经过 C；控制消息不允许嵌套中继。客户端互访要求经过的节点均允许客户端互通，服务节点自身的互访不受该开关影响。所有参与中继的节点必须升级，并具有一致的节点身份、IP、地址池和中继授权；新握手校验这部分成员表的摘要。旧节点仍可直接互通。

`relay:true` 授权 C 成为受信任路由器：每跳使用节点证书认证并加密，入口校验源地址所属成员，最终接收方信任 C 转发其他成员的源地址。它不是服务节点间的端到端加密；C 可以看到内层 IP 包，因此只给可信节点开启。客户端已建立的加密 P2P 仍保持端到端加密。

## 客户端直连

```ini
vpn-server = quic://vpn.example.com:8444/vpn
vpn-network = 10.77.0.0/16
vpn-tls-skip-verify = false
vpn-tls-ca = /path/to/vpn-ca.pem
vpn-peer-mode = auto
# Linux/macOS/Windows 均可留空自动选择；指定网卡失效时也会尝试新出口。
# vpn-peer-interface = Ethernet
```

默认 `relay` 保持中转；`auto` 在中转可用时后台尝试直连，支持 QUIC/TCP/WSS 及纯 UDP 接入。QUIC/TCP/WSS 需要启用主连接证书校验；纯 UDP 使用独立、始终校验服务器证书的 QUIC 控制连接，授权及撤销不经共享 PSK 的 UDP 控制通道传递。旧服务器没有声明相应能力时仍使用原中转协议。

新 ICE 对端可协商独立的 QUIC TCP 数据流：TCP 内层 IP 包以完整记录、批量写入该流，接收窗口按吞吐增长，避免旧版 1000 字节 VPN 分片及固定 960 MSS 对直连 TCP 的限制。UDP/ICMP 保持 DATAGRAM，旧对端继续使用原协议。数据流和控制流互相独立；数据流写入持续阻塞 10 秒会关闭该直连并自动回退中转。该模式下质量探测走独立可靠控制流，RTT 包含真实重传等待，避免把一次小数据报探测丢失直接放大为高丢包率。状态中的 `data_transport=quic-stream-tcp` 表明已协商此能力。

纯 UDP 接入示例：

```ini
# 服务端：主 VPN 仍然只有原生 UDP 入口。
vpn-quic-listen = ''
vpn-tcp-listen = ''
vpn-udp-listen = 0.0.0.0:8445
vpn-peer-listen = 0.0.0.0:8446
vpn-tls-cert = /etc/sgate/vpn-server.pem
vpn-tls-key = /etc/sgate/vpn-server.key
vpn-allow-client-to-client = true

# 客户端：地址仍是 udp://，不需要切换主 VPN 协议。
vpn-server = udp://vpn.example.com:8445/vpn
vpn-peer-mode = auto
vpn-tls-ca = /path/to/vpn-ca.pem
```

另放行 UDP 8446。该入口的证书需匹配客户端配置的服务器名称；系统信任的公开证书无需自定义 CA。`vpn-tls-skip-verify` 无法跳过 UDP P2P 独立控制连接的证书校验。主 UDP 会话的临时证书指纹与控制连接上的客户端私钥证明绑定，仅知道注册令牌不足以接管控制连接。

独立控制连接不可达、证书不受信任或本机无法创建直连 socket 时，继续通过主 DTLS/UDP VPN 中转。已建立的独立控制连接断开后立即作废本地直连授权并回退，控制连接恢复后自动重新尝试直连，不重建主 UDP VPN。无法读取或解析显式配置的 CA 文件仍会在配置校验阶段报错。

直连 UDP/ICMP 默认使用 QUIC DATAGRAM，不重传业务数据报，受 QUIC 拥塞控制。新客户端协商后，内层 TCP 使用独立 QUIC stream，按完整 IP 记录传输，避免大 TCP 包的 DATAGRAM 分片丢失；旧客户端仍使用原有 DATAGRAM 格式。中转数据面继续使用原接入协议，纯 UDP 仍为 DTLS/UDP。每次主会话生成临时客户端证书，服务器绑定 VPN IP、会话代次和证书指纹，跨服务端经 mTLS 交换授权。对端通过授权指纹互验身份，接收时继续检查内层源 IP 和目的 IP。

若双方在已认证的 QUIC 控制通道公布的本代 host/prflx 地址中存在同一物理子网的候选，且双方物理 MTU 至少比覆盖网 MTU 大 96 字节时，新客户端优先协商专用 DTLS/UDP 数据通道，承载完整的内层 TCP IP 包。每个 IP 包是独立的 AES-128-GCM 认证数据报，不在外层重传；内层 TCP 负责拥塞控制和重传。该通道避免当前 1000 字节兼容 DATAGRAM 格式对大 TCP 包的分片。双方先在 QUIC 控制通道交换绑定物理地址的 UDP 端点，再用本次授权的证书指纹互验身份，并校验随机会话令牌；端点只允许当前对端在本代 ICE/QUIC 信令中公布、且位于本机真实物理子网中的 IP；选择同一地址族并显式绑定源地址，避免临时 IPv6 地址和重新提名导致的快照差异。Windows 的 `/128` 地址从同网卡、无下一跳的有效直连路由中补齐物理网段，保留实际源 IP；默认路由和网关路由不用于该判断。每两秒发送独立加密保活，六秒无入站数据会关闭该直连世代，即使 QUIC 控制连接仍正常也会回退主中转。

双方同时支持时还会协商专用 TLS 1.3 TCP 数据连接；该监听器同样绑定协商的本地物理地址，证书指纹、随机令牌及对端 IP 校验保持一致。两个数据通道固定使用同一对物理 IP，避免重新提名过程中混用网卡地址。Linux 优先使用原生批量 UDP 发送，Windows/macOS 等平台优先使用批量 TLS 发送；双方可同时接收两条加密通道，因此两个方向可以采用不同传输。UDP 或 TCP 创建/握手失败时使用另一条可用通道；两条都不可达则保留 QUIC stream。地址较小的一方监听 TLS、另一方拨号。跨 NAT/TURN 不启用这些局域网优化。同子网 DTLS/UDP 通道可用时，UDP/ICMP 与无负载的 TCP ACK（含 SACK/ECN）走该通道；TCP ACK 使用独立的非阻塞队列，避免排在批量数据和可靠流重传后面。其他场景下 ACK、UDP/ICMP 使用 QUIC DATAGRAM。UDP 与 TCP 各自设置写超时，避免 ACK 发送改动并发 TCP 写入的截止时间。

检测到 Linux Wi-Fi 的同子网连接时，新对端还可协商最多四条 TLS 数据通道。先完成原有单通道认证，再为附加通道独立校验证书指纹、物理源 IP、会话令牌与通道编号；双方确认实际成功集合后按序号轮转传送完整记录，并按原顺序交付。附加连接失败时保留可用通道，未能建立多通道时按原单通道/UDP 策略继续；与旧对端继续单通道。多通道成功后，双方批量 TCP 优先使用这些 TLS 通道。每个组合记录最多 16 KiB，不增加无界用户态重排队列；每两秒发送通道保活，读取停滞六秒或写入停滞十秒会关闭该直连世代并回退中转。UDP/ICMP 和纯 TCP ACK 继续走独立数据报。`tcp_data_lanes` 显示实际使用的 TLS 通道数，`udp_data_batches` / `udp_data_packets` 记录 UDP 提交批次和 IP 包数。状态中的 `data_transport`（`dtls-udp`、`tls-tcp`、`quic-stream-tcp`）、`data_local_endpoint` 和 `data_endpoint` 显示本端实际发送 TCP 的传输、物理源地址及目的地址，可能与后续重新提名的 ICE 候选不同；`udp_data_endpoint` 和 `udp_data_local_endpoint` 记录专用 UDP 数据地址。

新客户端默认 `vpn-ice-policy=all`，使用标准 ICE（Pion ICE）：收集 host、server-reflexive、peer-reflexive 和 TURN relay 候选，执行带短期凭据认证的 STUN 连通性检查、角色协商、候选对提名、保活和重新提名。支持 IPv4/IPv6 外层 UDP 候选，UDP 受限网络可通过 TURN TCP/TLS 接入；覆盖网仍是 IPv4。ICE-TCP、mDNS 候选和 TCP relay 分配不在本次范围。对端证书指纹由已认证服务端授权，TURN 无法解密端到端 QUIC 业务。

内置 P2P 地址发现入口同时提供标准 STUN Binding，无第三方服务时也能尝试直连。可配置多个外部 STUN/TURN：

```ini
vpn-ice-policy = all
vpn-ice-servers-file = ice-servers.json
```

```json
[
  {"urls":["stun:stun.example.com:3478"]},
  {"urls":["turn:relay.example.com:3478?transport=udp","turn:relay.example.com:3478?transport=tcp","turns:relay.example.com:5349?transport=tcp"],"username":"vpn-user","credential":"replace-with-a-long-random-password"}
]
```

文件须限制本地读取权限；凭据不会进入 VPN 信令或状态接口。自签名 TURN TLS 可在该服务项添加 `ca_file`，路径相对 ICE JSON 文件，证书必须匹配 URL 主机名。自定义 CA 适用于 TLS/TCP；`turns` UDP/DTLS 使用系统信任库。`relay` 策略只收集 TURN 候选，必须配置 TURN；`legacy` 显式使用旧版认证 UDP 打洞。与旧版对端默认协商旧协议；仅 TURN 策略不会降级到旧版直连。

sgate 也可内置部署 TURN（可以使用外部 coturn 等标准 TURN 服务）：

```ini
vpn-turn-listen = 0.0.0.0:3478
vpn-turn-tcp-listen = 0.0.0.0:3478
vpn-turn-tls-listen = 0.0.0.0:5349
vpn-turn-public-ip = 203.0.113.10
vpn-turn-realm = sgate
vpn-turn-accounts-file = turn-accounts.json
vpn-turn-min-port = 49152
vpn-turn-max-port = 65535
```

账号文件格式 `{"users":{"vpn-user":"replace-with-a-long-random-password"}}`，用户名及密码独立于 VPN 账号。TLS 复用 VPN 服务端证书。放行监听端口和中继 UDP 端口范围；NAT 后部署需把整个范围一对一映射到该节点，public-ip 填实际可达 IP。内置 TURN 使用长期凭据、权限及 channel binding，最多 512 个分配；生产环境禁止中继到回环、链路本地和多播地址。私网部署也可填可达私网 IP。关闭 TURN 不影响主 VPN 中转。

首包走主中转，ICE/QUIC 握手成功后发送新包到候选路径。直连不可用时 ICE 可选择 TURN；ICE 整体失败时自动回退主 VPN/跨节点中转。ICE 连通性失败检测目标约 6 秒，具体取决于调度及网络；路径切换不重放已提交的数据包，内层 TCP 自行恢复丢包，内层 UDP 可能损失数据。

每两秒以端到端加密探测报文测量当前 ICE 路径和**实际主 VPN 中转路径**，记录 RTT 的指数移动平均及三秒探测超时率。当前 ICE 候选间由 ICE 重新提名；ICE 与主中转之间根据 RTT 加丢包惩罚选路，改善需超过 20% 加 5ms、连续三次，切换后至少保持十秒。它衡量时延及探测丢失，不进行饱和带宽测试。同子网专用 TCP 数据通道使用独立选路判定：普通排队波动不将批量 TCP 切往公网中转；连续三次直连评分高于中转三倍再加 10ms 时回退，恢复需低于中转两倍加 5ms，并遵守十秒保持时间。UDP 仍使用原判定，状态可同时显示 TCP 直连、UDP 中转；链路断开与授权失效优先于质量判定。主路径拥塞时探测也会排队，能反映实际转发质量。管理界面显示直连、TURN、中转及两条路径 RTT/探测超时率。

外层 ICE/socket 绑定物理网卡，避免全隧道路由递归；Linux/macOS/Windows 原生读取物理默认路由。每两秒检查网卡地址、物理默认出口及网关，变化稳定两次后自动重连。检测在 `relay` 模式和重试期间也运行。网卡仍可用时显式配置优先，失效时自动重新选择。客户端清理自己管理的旧路由，再按新出口恢复 TUN 地址、路由和 DNS；换网事件会打断旧拨号并跳过重试退避，新网关/路由暂未就绪时继续重试。无需人工停止启动 VPN，保留 TUN 设备并优先申请原 VPN IP（地址被占用时重新分配）。**主 DTLS/TCP/WSS 等加密会话会自动重建**，不是保证零中断的会话迁移；短暂停顿及数据丢失仍可能发生。未启用自动网络管理时需由外部网络管理器维护路由。

每客户端最多维护 64 个活跃对端，每个 ICE 世代本地/远端各最多 64 个候选，最多 8 个 ICE 服务、16 个 URL；控制记录最多 4096 字节。DATAGRAM 发送队列为 64 个 IP 包；协商的 TCP 专用数据面使用独立 256 包队列和发送工作协程，按 TLS 批大小合并已就绪记录。TCP 专用队列满时对读取 TUN 的生产者施加背压，避免主动丢弃 TCP 包；UDP 的队列入队仍不等待。数据写入十秒超时会关闭该直连，并唤醒等待者回退主中转；持续拥塞时单个 TUN 读取循环的其他业务仍可能受到排队影响。状态输出 `direct_send_queue_drops`、`direct_send_queue_peak_packets` 和 `direct_stream_max_write_wait_ms` 便于定位背压。按需建立连接，两分钟无业务流量回收。数据热路径使用原子路由缓存、复用报文池和分片工作区，避免每包争用全局对端锁及额外队列复制分配；探测不计入业务字节数。

## 撤销与边界

直连授权有效期 30 秒，从客户端收到授权时按本地单调时钟计算，客户端定期请求续期。关闭互访时停止签发，并向本机客户端及其他服务节点推送撤销。收到撤销立即关闭直连；控制路径不可达时，接收端在剩余租期结束后停止接收。账户撤销及主会话结束也会停止本机直连管理器；新分配的 IP 不继承旧会话身份。

双方若都恶意修改客户端，服务器无法阻止它们在公网自行通信。这里的撤销约束受信任 sgate 客户端；要求服务器逐包审计及强制拦截时应使用 `relay`。

证书、成员表、地址池、监听和直连模式修改后重启 VPN；客户端互访开关仍支持在线修改。当前最多 64 个静态服务节点，支持一个中间节点的两跳转发；不支持 IPv6 覆盖网、二层广播、超过一个中间节点的路径、自动成员发现或跨节点稳定客户端 IP 漫游。客户端改接另一服务器后从新的独占池获取地址。

管理概览显示服务节点在线状态/端点、客户端直连/TURN/中转状态及组网/直连独立字节数。服务端原客户端计数只代表实际经过服务器的中转数据，不能据此统计直连业务。

本机测试使用真实加密连接和内存 TUN，覆盖零客户端三节点互通、跨节点中转和 P2P（包含纯 UDP 与混合接入）、源地址校验、互访关闭、模拟 UDP 过滤打洞及断路回退、未授权证书、辅助控制私钥绑定、控制断线回退与恢复及过期授权拒绝；网络命令测试验证组网专用模式不改默认路由、DNS 或 NAT。这不替代真实公网 NAT、目标系统路由和防火墙验证，也不承诺跨地区性能。

独立 `sgate-vpn` 参数去掉 `vpn-` 前缀：`mesh-node-id`、`mesh-listen`、`mesh-udp-listen`、`mesh-tcp-listen`、`mesh-members-file`、`mesh-ca`、`mesh-cert`、`mesh-key`、`internet-egress`、`peer-listen`、`peer-mode`、`peer-interface`；网段参数仍为 `vpn-network`。

新增独立命令参数同样去掉 `vpn-`：`ice-policy`、`ice-servers-file`、`turn-listen`、`turn-tcp-listen`、`turn-tls-listen`、`turn-public-ip`、`turn-realm`、`turn-accounts-file`、`turn-min-port`、`turn-max-port`。本机测试另覆盖标准 STUN Binding、TURN UDP/TCP/TLS 真分配与断开回退、四种接入的模拟换网自动重连、地址保留及选路滞回。实际公网 NAT 穿透成功率和目标机器换网路由仍需部署验证。

## 性能验证方法

`go test ./internal/vpn -run '^$' -bench 'BenchmarkOverlayPooledQueue|BenchmarkPeerCachedDispatch|BenchmarkICEEncryptedLoopback' -benchtime=2s`。

本次本机样本：Apple M4、macOS/arm64，1280 字节内层 IP、8 包在途窗口、真实 ICE/QUIC 加密及内存 TUN，逐包校验到达，约 **99.26 MB/s（794 Mbit/s）**。固定 QUIC UDP 包长 1200 字节，避免换路径继承旧 PMTU。该结果包含分片与重组，未经过 TURN 或公网 NAT，不能视为公网吞吐保证。队列复用与路由调度微基准分别约 36.6 ns/包、88.0 ns/包，均为 0 B/包、0 次分配；端到端加密传输仍有协议栈及测试设备的分配。

可复制 `samples/vpn-ice-servers.json`、`samples/vpn-turn-accounts.json` 后替换示例域名和密码。不同地域、CPU、NAT、网卡、MTU、TURN 带宽及实际换网恢复时间需在部署环境测量。

## 物理环境验证

同子网优化需要检查两端真实物理 MTU：专用 UDP 通道要求至少预留 96 字节。例如 Windows WLAN 为 1472、Ubuntu WLAN 为 1500 时，可在所有测试服务端和客户端统一设置 `vpn-mtu=1376`（独立命令配置为 `mtu=1376`），再重启测试会话。不要仅按常见的 1500 假设选择 1380；该例中 1380 会触发 UDP 能力保护并回退 TLS。物理 MTU 不需要修改，产品默认覆盖 MTU 仍为 1280。跨 NAT 或其他链路需另外验证实际路径限制。

90% 裸局域网吞吐是实测验收目标，目前不作跨设备保证。使用 `scripts/vpn-traffic` 和 `scripts/benchmark-vpn-p2p.ps1` 固定数据量、方向、底层地址与地址族，交替测量至少 5 轮；结果保留完整分布和直连/中转计数。具体运行方式见 `scripts/vpn-traffic/README.md`。路由选择连续三次的优势判定只累计双方均有新结果的探测，不把重复定时检查当作新证据。


2026-12-01 的四节点复测中，TCP/UDP/WSS/QUIC 服务端组网均通过零客户端、双向 2 MiB SHA-256 校验，服务器默认路由保持不变。最终五轮、每方向 4 MiB 的 Wi-Fi 测量中，裸网 Windows→Ubuntu / Ubuntu→Windows 中位数为 4.56 / 13.17 Mbps，VPN 自动选路为 2.28 / 2.60 Mbps，**未达到 90% 目标**。多轮业务走中转，ICE 也在同一网卡的两个 IPv6 地址间切换，不能据此计算固定候选下的纯直连封装开销。具体结果、每轮路径计数、测试版本及限制见 [本次验证报告](vpn-performance-validation-20261201.json)。


## 两跳中继及后续性能复测

同日后续测试验证了 A→C→B：三逻辑节点部署在两台物理服务器上，C 位于独立网络命名空间，A–B 直接端点不可达；零客户端条件下，双向 2 MiB SHA-256 校验通过，5 次 ping 无丢包、TTL 为 63。真实中继使用 mTLS/TCP；四种组网传输、直连恢复回切、中继撤除和授权边界在本机集成测试覆盖。临时 C、代理和网卡已移除，服务器默认路由保持原样。

最终客户端版本使用独立 ACK 数据报、发送队列背压、Linux UDP 部分提交修正、Windows `/128` 地址的真实直连前缀，以及可协商并行 TLS 数据通道。一次附加连接失败后，双方保留了 3 条 TLS 通道，未重建主 VPN。测试覆盖 MTU 为 1360，物理 Windows WLAN 为 1472、Ubuntu WLAN 为 1500；产品默认覆盖 MTU 仍为 1280。

固定物理源/目的 IP 与地址族，交替测量五轮、每方向 8 MiB，结果如下。裸网每次为一条应用 TCP；VPN 也为一条内层应用 TCP，但使用 3 条外层 TLS，因此比值不是相同拥塞控制条件下的纯封装开销。

| 方向 | 裸网中位数 Mbps | VPN 中位数 Mbps | 中位数比值 |
|---|---:|---:|---:|
| Windows→Ubuntu | 3.440 | 3.735 | 108.6% |
| Ubuntu→Windows | 9.280 | 8.467 | 91.2% |

**本轮中位数达到目标，但稳定达到 90% 尚未验收通过。** 下行 VPN 单轮范围为 3.470–8.524 Mbps，最后一轮只有对应裸网的 21.9%。所有数据均通过 SHA-256；主会话保持 1、直连队列无溢出，观测窗口主中转 IP 业务字节增量为 0。第 1 轮业务前的一次状态采样为 TCP 中转，后续 VPN 边界状态均为直连；严格的全部边界状态检查仍保留失败标记，没有删除该样本。

无线 4 包小批次、调度让步及 XOR 纠错实验均未改善实测吞吐，已撤回；失败分布和最终全部原始样本均保留在 [本次中继与性能报告](vpn-transit-stream-validation-20261201.json)。当前只验证了同一 Wi-Fi 的两客户端 TCP；独立 NAT、真实双网卡切换及全硬件吞吐保证不由此测试建立。临时测速/上传监听与公开下载目录已清理，四台机器保持测试 VPN 运行。

## 下行接收与 TLS 条带优化复测

同日进一步加入 Windows Wintun 批量写入：同步复制一批已就绪 IP 包后，按逆调用顺序提交，利用 [Wintun 的分配顺序交付约定](https://git.zx2c4.com/wintun/tree/api/wintun.h) 保持包序，并让就绪前缀一起发布。成功分配的前缀在后续分配失败时仍全部提交，避免留下未释放的环形缓冲区占位；不等待凑包，不保留调用方缓冲区。批次最多 16 包，新增写入包数、提交批次数与最大批次统计。

Linux 的并行 TLS 发送条带缩为 4096 字节，让一批数据更早分散到各通道；接收仍接受原有 16384 字节条带，兼容已有 Windows 客户端。不同发送条带大小的双向有序传输、附加通道失败、UDP 端口失联回退及完整 VPN 竞态测试均通过。尝试 Linux 下行 UDP、Windows 上行 TLS 的实验下行仅为裸网的 58.6%，已撤回。

固定源/目的地址与地址族、4 条外层 TLS、MTU 1360，每次交替测量五轮、每方向 8 MiB。两次相同最终版本的全部结果如下：

| 测量 | 裸网上行 / VPN Mbps | 上行中位数比值 | 裸网下行 / VPN Mbps | 下行中位数比值 |
|---|---:|---:|---:|---:|
| 第一次 | 3.991 / 3.222 | 80.7% | 4.485 / 4.466 | 99.6% |
| 原样复核 | 4.573 / 4.151 | 90.8% | 4.188 / 5.401 | 128.9% |
| 合并全部十轮 | 4.282 / 3.687 | 86.1% | 4.323 / 4.823 | 111.6% |

**下行合并中位数超过裸连接，双向稳定 90% 尚未验收通过。** 十轮中两轮下行配对比值低于 90%，上行合并中位数只有 86.1%。所有传输双向 SHA-256 校验通过，最终两次测量的全部路径边界为直连、主会话未重建、直连队列无溢出，主中转业务字节计数不增长。批量接收统计确认生效。

前面的仅 Windows 批量接收版本下行 VPN 中位数为 9.249 Mbps、裸网为 10.906 Mbps（84.8%）。后续裸网本身降到约 4.2–4.5 Mbps；无线环境变化使这些顺序实验不足以证明某项代码调整带来了因果上的速度提升。Ubuntu 当前为 2.467 GHz Wi-Fi，信号强、省电已关闭、CPU 负载低；TCP 采样可见重传及拥塞窗口下降。VPN 的四条外层 TCP 与裸网的一条 TCP 拥塞控制条件不同，超过 100% 表示这组应用吞吐测量超过裸连接，不能理解为超过物理链路容量。

全部四组原始结果、失败实验、十轮合并统计、构建哈希及验证条件见 [下行优化验证报告](vpn-downlink-validation-20261201.json)。暂未建立稳定双向接近裸网的保证。

复核结束后已验证四台机器的测试 VPN 持续运行、运行版本哈希符合记录，Windows 与三台 Linux 的默认路由保持原样。临时测速监听、结果上传监听及公开下载目录已清理；临时构建入口保留在本机私有测试目录，已从工作区移除。

## 第二轮交替对照及撤回的实验

本轮没有获得可确认的双向性能增益，已恢复上一轮的 4 KiB 条带版本。先按 16 KiB→4 KiB→4 KiB→16 KiB 做交替对照，再分别测试 Linux TLS 接收批处理、8 KiB 条带。每阶段交替测量三轮、每方向 4 MiB；各方案合并六轮。Windows 版本、物理地址/地址族和覆盖 MTU 保持一致，目标协商 4 条 TLS 通道。A、B、D 全部观测为 4 条且主中转计数不增长；C 的第六阶段观测到 3/4 条通道变化及主中转业务字节增长，因此不能作为纯 P2P 吞吐结果。

| 方案 | 上行：中位数之比 / 配对比值中位数 | 下行：中位数之比 / 配对比值中位数 |
|---|---:|---:|
| 原版 16 KiB | 73.6% / 68.8% | 110.4% / 98.8% |
| 保留的 4 KiB | 80.6% / 80.8% | 102.7% / 106.3% |
| TLS 接收批处理实验，已撤回 | 77.1% / 96.7% | 94.3% / 91.0% |
| 8 KiB 实验，已撤回 | 106.6% / 79.4% | 109.7% / 117.5% |

四组均未通过预先记录的双向 90% 验收条件：上下行既要满足中位数之比，也要满足逐轮配对比值中位数。8 KiB 的例子再次说明，只看中位数之比会产生误导。分析脚本保留原指标，同时新增配对中位数与全部配对样本的独立检查。

交替对照没有复现“4 KiB 必然造成上行退化”的判断，原版同样有明显上行不足。无线时变及多层 TCP 的影响尚未被完全隔离，不能把顺序测试的相对比值当作因果证明；也不能用此处 4 MiB 的绝对速度直接比较上一轮 8 MiB 的结果。所有 48 次双向传输均完成 SHA-256 校验，测试结果、失败实验、验证条件与最终恢复版本见 [第二轮验证报告](vpn-performance-round2-validation-20261201.json)。Linux TLS 接收实验通过了证书绑定、混合记录长度、附加通道失败和 UDP 断路回退专项测试，但没有稳定的双向吞吐收益，因此没有保留。

本轮结束后已恢复 4 KiB 版本并核对运行哈希；四台机器保持测试 VPN 运行，默认路由保持原样。临时测速、上传和 TCP 采样进程、公开脚本/阶段文件目录以及工作区临时构建入口均已清理。

## 管理界面的服务节点拓扑

各服务端的 Web 管理控制台在「实时概览」显示服务节点拓扑，随现有状态轮询自动刷新，无需新增配置。图中突出显示本节点，列出成员配置中的服务节点及 VPN IP，并区分本节点直连、中继路径（例如 A → C → B）和对端通告的链路。点击节点可以查看当前路径、本节点所用的 QUIC/UDP/TCP/WSS 协议、外层连接端点、中继能力、已知相邻节点及连接错误；中继目的节点显示的协议和连接端点属于本节点到下一跳的连接。

这是当前服务节点的局部视图：灰色表示从本节点当前不可达，不代表该机器全局离线；对端通告也不代表完整的集群拓扑。只有已建立直连且支持邻接通告的对端才提供邻接信息，通告超过 15 秒会失效，旧版本对端的直连状态仍正常展示。旧版本本地服务端未提供本节点标识时，界面会提示更新，不会猜测本节点身份。

拓扑最多显示组网支持的 64 个成员；多节点和窄屏可滚动查看，节点支持键盘选择，状态更新会保留所选节点。界面支持中英文，停用 VPN 或客户端角色下隐藏该服务节点拓扑。
