"use strict";
const { t, configDescription, localText, localAttr } = sgateI18n;
const $ = (id) => document.getElementById(id);
let state = {},
  revision = "",
  epoch = 0,
  previous = null,
  points = [],
  chartPointer = null,
  servicePID = 0,
  serviceRestarting = false;
let servicePendingListeners = [];
let serverTunnelListeners = [];
let tunnelAccountsLoad = 0;
let tunnelAccountsRevision = "", tunnelAccountRows = [], tunnelAccountsBusy = false, tunnelAccountsEnabled = false, tunnelAccountsCanCreate = false;
let tunnelAccountCreateMappings = null;
let configRole = "";
let proxyVPNModeOverride = false, appliedVPNMode = "";
let activeConfigSection = "";
const configSections = {
  mappings: "代理映射",
  connection: "代理连接",
  performance: "代理性能",
  noise: "代理白噪音",
  vpn: "VPN 配置",
  management: "Web 管理",
  framework: "服务框架",
};
const proxyPerformanceFields = new Set([
  "reconnect-min", "reconnect-max", "offline-timeout", "session-ttl", "max-sessions", "max-streams", "buffer-bytes", "heartbeat", "heartbeat-timeout",
  "quic-initial-packet-bytes", "quic-stream-window", "quic-connection-window", "quic-stream-buffer",
  "quic-replay-bytes", "quic-receive-bytes", "memory-budget-bytes",
]);
let vpnConfigSupport = null;
let vpnProbeState = null;
let vpnAccountsView = null, vpnAccountsBusy = false;
const vpnAccountsPerPage = 64;
let vpnAccountPage = 1, vpnAccountDirty = false, vpnAccountQuery = "";
let vpnRestartButtons = [];
let vpnRestartFields = new Set(), vpnRestartTracking = null;
// Keep each role's expanded sections across saves and language changes.
const configGroupOpen = new Map();
let configInputs = [],
  configSaving = false,
  loggingOut = false;

function configSectionForField(field) {
  if (field.key.startsWith("vpn-")) return "vpn";
  if (field.kind === "proxies" || ["proxies", "proxies-file"].includes(field.key)) return "mappings";
  if (field.group === "服务框架") return "framework";
  if (field.group === "Web 管理") return "management";
  if (field.key.startsWith("noise-")) return "noise";
  if (proxyPerformanceFields.has(field.key)) return "performance";
  return "connection";
}

// Keep VPN editors small without changing option names or save behavior.
const vpnParameterSections = [
  {id:"basic", title:"基础连接与设备", keys:["vpn-mode","vpn-server","vpn-network","vpn-tun-name","vpn-manage-network"]},
  {id:"listeners", title:"客户端接入监听", keys:["vpn-quic-listen","vpn-udp-listen","vpn-tcp-listen"]},
  {id:"identity", title:"VPN 身份认证", keys:["vpn-key-file","vpn-require-account","vpn-accounts-file","vpn-credentials-file"]},
  {id:"certificates", title:"VPN 证书与校验", keys:["vpn-tls-cert","vpn-tls-key","vpn-tls-ca","vpn-tls-skip-verify"]},
  {id:"routing", title:"路由与 DNS", keys:["vpn-routes","vpn-ip-whitelist","vpn-dns","vpn-dns-service","vpn-block-ipv6"]},
  {id:"access", title:"访问控制与出口", keys:["vpn-max-clients","vpn-egress-interface","vpn-allow-private","vpn-allow-client-to-client","vpn-internet-egress"]},
  {id:"host-services", title:"VPN 内网访问本机服务", keys:["vpn-host-services-enabled","vpn-host-services-sources","vpn-host-services-ports"]},
  {id:"peers", title:"P2P 与 ICE", keys:["vpn-peer-mode","vpn-peer-skip-verify","vpn-peer-interface","vpn-peer-listen","vpn-peer-advertise","vpn-ice-policy","vpn-ice-servers-file"]},
  {id:"mesh", title:"组网开关与成员", keys:["vpn-mesh-enabled","vpn-mesh-node-id","vpn-mesh-members-file","vpn-mesh-access-file"]},
  {id:"mesh-addresses", title:"节点地址与通告", keys:["vpn-mesh-network","vpn-mesh-ip","vpn-mesh-relay"]},
  {id:"mesh-listeners", title:"组网监听", keys:["vpn-mesh-listen","vpn-mesh-udp-listen","vpn-mesh-tcp-listen"]},
  {id:"mesh-certificates", title:"组网证书", keys:["vpn-mesh-ca","vpn-mesh-cert","vpn-mesh-key"]},
  {id:"turn-listeners", title:"TURN 监听与地址", keys:["vpn-turn-listen","vpn-turn-tcp-listen","vpn-turn-tls-listen","vpn-turn-public-ip"]},
  {id:"turn-auth", title:"TURN 认证与端口", keys:["vpn-turn-realm","vpn-turn-accounts-file","vpn-turn-min-port","vpn-turn-max-port"]},
  {id:"performance", title:"传输与性能", keys:["vpn-mtu","vpn-queue-max-age","vpn-udp-send-interval","vpn-tcp-notsent-lowat"]},
  {id:"noise", title:"VPN 白噪音", keys:["vpn-noise-rate","vpn-noise-traffic","vpn-noise-idle","vpn-noise-idle-after"]},
  {id:"other", title:"其它 VPN 参数", keys:[]},
];
// Server settings have a purpose layer above the existing small option groups.
const vpnServerParameterFamilies = [
  {id:"base", title:"基础与运行", description:"运行模式、虚拟网络、性能与白噪音。", categories:["basic","performance","noise","other"]},
  {id:"clients", title:"客户端接入与访问", description:"客户端接入监听、认证、访问权限与 P2P 发现。", categories:["listeners","identity","certificates","routing","access","peers"]},
  {id:"mesh", title:"服务节点组网", description:"服务节点之间的连接、成员表和双向认证证书。", categories:["mesh","mesh-addresses","mesh-listeners","mesh-certificates","host-services"]},
  {id:"turn", title:"TURN 中继服务", description:"为客户端 P2P 提供 TURN 中继、账号与端口配置。", categories:["turn-listeners","turn-auth"]},
];
function vpnParameterFamily(category) {
  return vpnServerParameterFamilies.find(family => family.categories.includes(category));
}
function vpnParameterSection(key) {
  return vpnParameterSections.find(section => section.keys.includes(key)) || vpnParameterSections.at(-1);
}
const vpnICEConcepts = [
  ["ICE", "交互式连接建立：协调双方收集候选地址、交换地址、双向探测并选定可用路径。标准 ICE 遵循 RFC 8445，不保证一定能直连。"],
  ["STUN", "帮助发现 NAT 映射后的公网 IP 和端口，并用于连通性探测。直连成功后，业务数据不经过 STUN 服务器。"],
  ["TURN", "提供中继地址并转发业务数据，供无法直接互通的客户端使用；需要配置可用的 TURN 服务及认证信息。"],
];
const vpnICEPolicies = [
  ["all", "标准 ICE：允许探测本机地址、公网映射地址及已配置的 TURN 中继地址，按候选优先级和探测结果选择路径。"],
  ["relay", "仅使用 TURN 中继候选，不尝试客户端直连；需要可用的 TURN 配置。"],
  ["legacy", "使用旧版打洞机制，供兼容旧版部署时选择。"],
];
function vpnICEHelpLink() {
  const link = document.createElement("a");
  link.href = "#vpn-ice-help";
  link.className = "vpn-ice-help-link";
  link.setAttribute("aria-haspopup", "dialog");
  link.setAttribute("aria-controls", "vpn-ice-help");
  localText(link, () => t("了解 ICE / STUN / TURN"));
  link.addEventListener("click", event => { event.preventDefault(); showVPNICEHelp(); });
  return link;
}
function showVPNICEHelp() {
  const body = $("vpn-ice-help-body");
  body.replaceChildren();
  const heading = title => {
    const h = document.createElement("h3"); localText(h, () => t(title)); body.append(h);
  };
  const paragraph = text => {
    const p = document.createElement("p"); localText(p, () => t(text)); body.append(p);
  };
  const definitions = entries => {
    const list = document.createElement("dl");
    for (const [name, text] of entries) {
      const dt = document.createElement("dt"), dd = document.createElement("dd");
      dt.textContent = name; localText(dd, () => t(text)); list.append(dt, dd);
    }
    body.append(list);
  };
  heading("ICE、STUN、TURN 的分工");
  definitions(vpnICEConcepts);
  const standard = document.createElement("a");
  standard.href = "https://www.rfc-editor.org/rfc/rfc8445";
  standard.target = "_blank";
  standard.rel = "noopener noreferrer";
  standard.className = "vpn-ice-help-link";
  localText(standard, () => t("RFC 8445 协议标准原文（新窗口）"));
  body.append(standard);
  heading("标准 ICE 如何建立连接");
  paragraph("先收集物理网卡地址、STUN 公网映射地址和 TURN 中继地址，通过控制连接交换候选地址，再实际探测候选地址组合并选定可用路径。STUN/TURN 候选取决于当前网络及服务配置。ICE 选择可用路径，不代表完成了带宽测速。请勿将 VPN 虚拟 IP 当作公网候选地址。");
  heading("sgate 中的策略");
  paragraph("需要设置 vpn-peer-mode = auto 才会尝试客户端 P2P；vpn-peer-mode = relay 使用 VPN 服务端中转。vpn-ice-policy 控制 ICE 候选策略，名称相同的 relay 含义不同。");
  definitions(vpnICEPolicies);
  heading("直连失败后的路径");
  paragraph("直连可用时，业务数据在客户端间传输；选中 TURN 时，业务数据经 TURN 转发。P2P 路径建立失败或失效时，sgate 自动回退到原 VPN 服务端中转路径。TURN 中继与 VPN 服务端中转是两种不同的路径；未配置本地 ICE 服务时，可使用服务端下发的临时 TURN 凭据。回退仍要求原 VPN 会话及转发路径可用。");
  const dialog = $("vpn-ice-help");
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
}
$("vpn-ice-help-close").addEventListener("click", () => $("vpn-ice-help").close());

// Documentation uses metadata only; never read editable values or secret contents.
const parameterHelpTopics = [
  ["vpn-peer-advertise", "例如将公网 UDP 9446 转发到本机 UDP 8446，填写 p2p.example.com:9446。客户端重连后将使用该地址进行 QUIC 地址发现和 STUN 探测。端口转发需在网关另行配置。", "For public UDP 9446 forwarded to local UDP 8446, enter p2p.example.com:9446. Reconnecting clients use this endpoint for QUIC rendezvous and STUN. Configure forwarding separately on the gateway."],
  ["vpn-mesh-access-file vpn-mesh-members-file", "本节点接入授权文件登记对端节点 ID、实际来源外网 IPv4 和独立 KEY；成员文件中的 key 则填写由目标节点签发的 KEY。接收方签发 KEY，主动方使用它建立双向会话，无需反向 KEY；独立反向连接仍需授权。不能用 VPN IP 代替外网来源 IP。KEY 为安全随机的 64 个十六进制字符，在线生成后可复制；保存后默认隐藏，可点击“显示 KEY”查看，已有条目留空保留。正在使用的授权文件保存后立即在线生效；修改或删除授权会断开使用旧授权的会话。成员配置或文件路径变更仍需应用；空授权数组拒绝所有独立入站接入。探测也校验来源 IP 和 KEY。", "Local access grants register each incoming node ID, actual external source IPv4 and unique KEY. Membership key values are issued by the destination node. The receiver issues the KEY and the initiator uses it for a bidirectional session, without a reverse KEY. Independent reverse connections still need authorization; VPN addresses are not external source addresses. Generate random 64-character hexadecimal keys. Saved keys are hidden by default; click Show KEY to reveal them, or leave existing keys blank to retain them. Saving the active grant file updates admission immediately. Changing or removing grants disconnects sessions using the old grant. Membership or path changes still require applying; an empty grants array rejects all independent inbound access. Probes also verify source IP and KEY."],
  ["vpn-mode vpn-network vpn-tun-name vpn-manage-network vpn-client-ip", "先确定运行模式和不与物理网络重叠的 VPN 子网，再配置设备与网络管理。服务端和客户端子网必须一致，客户端地址由服务端分配。自动管理网络需要管理员权限；应用网络设置会重建 VPN，可能中断连接。", "Choose the mode and a VPN subnet that does not overlap physical networks, then configure the device and network management. Both endpoints must use the same subnet; the server assigns client addresses. Automatic network management requires administrator privileges. Applying network changes rebuilds VPN and may interrupt connections."],
  ["vpn-server vpn-quic-listen vpn-udp-listen vpn-tcp-listen vpn-key-file key-file vpn-tls-cert vpn-tls-key", "客户端 URL 的协议、地址和端口必须对应服务端监听。纯 UDP 与 QUIC 使用不同 UDP 端口；TCP/WSS 共用 TLS 监听。共享密钥须两端一致，VPN 密钥或证书留空时按参数说明复用代理设置。只开放实际启用的监听，并同步放行防火墙。", "The client URL scheme, address and port must match a server listener. Raw UDP and QUIC need different UDP ports; TCP/WSS share a TLS listener. Shared keys must match. Empty VPN key or certificate paths reuse proxy settings as described above. Open the enabled listeners in the firewall."],
  ["vpn-require-account vpn-accounts-file vpn-credentials-file vpn-key-file", "VPN 账号与代理账号、网页管理员账号相互独立。服务端配置账号文件后启用账号认证，客户端凭据文件提供一个对应账号；账号认证不能替代传输所需的共享密钥。可先分别保存文件路径，再在应用配置时检查文件内容。", "VPN accounts are separate from proxy and Web administrator accounts. A server account file enables account authentication; the client credentials file supplies a matching account. Account authentication does not replace the transport shared key. Paths can be saved individually before file contents are checked when applying."],
  ["vpn-tls-ca vpn-tls-skip-verify vpn-peer-skip-verify vpn-peer-mode vpn-peer-listen tls-ca", "CA 用于信任服务端证书，证书还须匹配实际连接的主机名或 IP。客户端 P2P 需要可信的控制连接；纯 UDP 接入的独立 P2P 控制连接默认校验证书。测试环境可在第三步单独跳过服务端校验。", "The CA establishes trust in the server certificate; the certificate must also match the connected hostname or IP. Client P2P needs a trusted control channel. By default, raw UDP P2P verifies its separate control connection, regardless of the primary connection's skip-verification setting."],
  ["vpn-peer-mode vpn-peer-interface vpn-peer-listen vpn-ice-policy vpn-ice-servers-file vpn-allow-client-to-client", "先允许客户端互访，再由客户端选择 auto 尝试直连。ICE 的 all 探测可用候选，relay 只使用 TURN，legacy 用于兼容旧打洞机制。STUN 发现公网映射，TURN 在不能直连时转发；未指定 ICE 服务时可接收内置 TURN 临时凭据。直连建立失败或失效时回退 VPN 服务端中转，前提是原会话和转发路径可用。网卡留空可自动选择。", "Enable client communication, then select auto on clients to attempt P2P. ICE all checks available candidates, relay uses TURN only, and legacy supports older hole punching. STUN discovers public mappings; TURN forwards traffic when direct paths fail. Clients without local ICE servers can receive temporary built-in TURN credentials. Failed or lost P2P paths fall back to VPN server forwarding if the original session and path remain available. Leave the interface empty for automatic selection."],
  ["vpn-routes vpn-ip-whitelist vpn-dns vpn-dns-service vpn-block-ipv6 vpn-manage-network vpn-network", "路由决定哪些 IPv4 流量进入 VPN；直连白名单优先于 VPN 和 DNS 路由，不能与 VPN 子网重叠。DNS 地址还需要可达的转发路径。自动配置依赖网络管理开关；IPv6 当前不能通过 VPN 转发，阻断开关用于防止公网 IPv6 绕过。", "Routes select IPv4 traffic for VPN. The bypass whitelist takes priority over VPN and DNS routes and must not overlap the VPN subnet. DNS servers also need a reachable forwarding path. Automatic configuration depends on network management. IPv6 forwarding is unsupported; blocking prevents public IPv6 traffic from bypassing VPN."],
  ["vpn-host-services-enabled vpn-host-services-sources vpn-host-services-ports", "开启后仅对 VPN 网卡上、目标为本节点 VPN IP 的流量增加 INPUT 放行。来源可填 server-b（仅节点 VPN IP，不含其客户端网段）、VPN IP/CIDR，或 *；端口如 tcp:8000,udp:53。节点 ID 随认证地址通告更新，离线或未知时不放行。启用后不匹配来源或端口的 VPN TCP/UDP 入站会被拒绝，ICMP 等其它协议保持原策略，公网规则不会改变。修改需保存并应用；关闭、停止 VPN 或正常退出时清理专属规则。UFW 重载后会自动重建。仅支持 Linux，需 vpn-manage-network=true。", "Adds INPUT permissions only for the VPN interface and local VPN IP. Sources accept node IDs (host IP only), VPN IPv4/CIDRs or *. Ports use tcp:8000,udp:53. Node addresses follow authenticated advertisements; unknown/offline IDs are not allowed. Unmatched VPN TCP/UDP input is rejected. Other protocols retain existing policy. Save and apply changes. Disable or stop removes owned rules; UFW reload is repaired. Requires Linux and automatic network management."],
  ["vpn-allow-private vpn-allow-client-to-client vpn-internet-egress vpn-egress-interface vpn-max-clients vpn-manage-network", "私网访问、客户端互访和互联网出口分别控制不同的转发权限，按所需访问范围开启。服务端出口网卡留空按当前路由识别；组网服务器不修改自身默认出网路由。降低客户端数量上限只限制新连接，不会踢出现有客户端。", "Private-network access, client communication and internet egress control different forwarding permissions. Enable the access you need. An empty server egress interface follows the current route; mesh servers retain their host default route. Lowering the client limit restricts new connections without disconnecting existing clients."],
  ["vpn-mesh-enabled vpn-mesh-node-id vpn-mesh-access-file vpn-mesh-network vpn-mesh-ip vpn-mesh-relay vpn-mesh-members-file vpn-mesh-ca vpn-mesh-cert vpn-mesh-key", "开启组网前，需要唯一节点 ID、本节点地址段及匹配的双向认证证书。节点 ID 必须匹配证书 DNS SAN，证书与私钥必须配对，并由可信 CA 签发。本节点地址段由 vpn-mesh-network 设置，本节点 IP 由 vpn-mesh-ip 设置；连接后以签名通告自动学习远端地址。主动连接需要对端身份、端点和对端签发的 KEY，不能出现地址段冲突。可先单独保存各项，开启组网或应用时统一校验并定位错误。关闭组网保留配置。", "Before enabling mesh, provide a unique node ID, local subnet and matching mutual-authentication certificates. The ID must match a certificate DNS SAN; the certificate and private key must match and chain to a trusted CA. Set the local prefix with vpn-mesh-network and node IP with vpn-mesh-ip. Signed announcements learn remote ownership automatically. Outbound connections require peer identities, endpoints and receiver-issued keys; address ranges must not overlap. Save fields independently, then validate dependencies when enabling or applying. Disabling mesh retains settings."],
  ["vpn-mesh-listen vpn-mesh-udp-listen vpn-mesh-tcp-listen vpn-mesh-members-file vpn-mesh-enabled vpn-mesh-ca vpn-mesh-cert vpn-mesh-key", "成员表中的外部端点须对应目标节点实际监听，使用物理网络可达地址而非 VPN 虚拟地址。QUIC、UDP/DTLS 和 TCP/WSS 均使用组网双向证书认证；UDP 与 QUIC 不能占用同一 UDP 端口。至少保留所需的可达路径，防火墙同步放行。通过第三节点中继还需在成员表配置相应 relay 能力。", "External membership endpoints must match the destination listener and use physically reachable addresses, not VPN virtual addresses. QUIC, UDP/DTLS and TCP/WSS use mesh mutual certificate authentication. UDP and QUIC cannot share a UDP port. Keep a reachable path and open its firewall ports. Routing through a third node also requires the appropriate relay capability in membership."],
  ["vpn-turn-listen vpn-turn-tcp-listen vpn-turn-tls-listen vpn-turn-public-ip vpn-turn-realm vpn-turn-accounts-file vpn-turn-min-port vpn-turn-max-port vpn-ice-servers-file vpn-tls-cert vpn-tls-key", "TURN 监听负责接收分配请求，业务转发还需要对外可达的公网 IP 和完整中继端口范围，下限不能大于上限。留空账号文件时，已获中转授权且未配置 ICE 服务的 P2P 客户端可自动获取临时凭据。指定账号文件时，客户端须手动配置 TURN URL 与凭据。TLS 复用 VPN 证书。", "TURN listeners accept allocation requests; relaying also requires a reachable public IP and the full relay port range, with minimum no greater than maximum. With no account file, authorized P2P clients without local ICE servers can receive temporary credentials. Static accounts require client TURN URLs and credentials. TLS uses the VPN certificate."],
  ["vpn-mtu vpn-queue-max-age vpn-udp-send-interval vpn-tcp-notsent-lowat", "MTU 过大可能导致分片或丢包；应结合物理链路与封装开销选择。队列过期会丢弃排队过久的数据，弱网 TCP 建议保持 0；纯 UDP 发送间隔只影响本端发送，不能提供业务包重传。TCP 水位只适用于 Linux 服务端 TCP/WSS。调优应同时测量双向吞吐、时延和丢包。", "An excessive MTU can cause fragmentation or loss; account for physical MTU and encapsulation overhead. Queue expiry drops old packets; keep 0 for weak-network TCP. Raw UDP pacing affects local sends and does not add payload retransmission. The TCP watermark applies only to Linux server TCP/WSS. Measure both directions, latency and loss when tuning."],
  ["vpn-noise-rate vpn-noise-traffic vpn-noise-idle vpn-noise-idle-after", "速率决定每条连接的白噪音预算，业务与空闲开关决定何时发送。速率为 0 时关闭；空闲阈值根据双向业务 IP 数据判断。业务排队或拥塞时让出发送机会，不补发暂停额度。该组独立于代理 noise-*，噪音也占用带宽。", "The rate sets padding budget per connection; traffic and idle switches control when it is sent. A zero rate disables it. Idle state depends on bidirectional IP traffic. Padding yields to queued business traffic or congestion without accumulating paused credit. These settings are separate from proxy noise-* and consume bandwidth."],
  ["listen target addr allowed-targets path server proxies proxies-file send-addr allow-reverse", "监听负责入口，远程服务地址负责连接隧道，后端地址决定最终转发目标；请勿混淆三者。客户端选择后端还需服务端允许列表及 send-addr 配合。代理映射可分别指定监听、服务端和凭据；独立映射文件优先于内联列表。", "The listener accepts traffic, the remote server URL connects the tunnel, and the backend is the final forwarding destination. Client-selected backends require the server allowlist and send-addr. Mappings can specify separate listeners, servers and credentials; an external mapping file takes priority over the inline list."],
  ["password username accounts-file key-file proxies", "隧道认证与网页管理认证独立。账号模式使用服务端账号文件和客户端对应凭据，映射可覆盖公共凭据；共享密钥用于加密，不能当作账号密码。修改认证设置时应同步对端，避免重连后认证失败。", "Tunnel authentication is separate from Web management authentication. Account mode uses a server account file and matching client credentials; mappings can override shared credentials. The shared key encrypts traffic and is not an account password. Coordinate authentication changes with peers to avoid failures on reconnect."],
  ["tls-cert tls-key tls-ca quic-listen path listen", "服务端证书与私钥必须配对，客户端 CA 用于验证服务端。WSS 与 QUIC 需要相应 TLS 配置，URL 主机名或 IP 应包含在证书中。证书文件必须在进程所在机器可读；更改文件路径不会自动把文件分发给对端。", "Server certificates and private keys must match; client CAs verify the server. WSS and QUIC require the appropriate TLS configuration, and the URL hostname or IP must be covered by the certificate. Files must be readable on the process host; changing paths does not distribute files to peers."],
  ["reconnect-min reconnect-max offline-timeout session-ttl heartbeat heartbeat-timeout", "重连采用带抖动的退避，最大间隔不能小于最小间隔。客户端离线保留与服务端会话保留共同影响断线恢复；心跳用于发现失联，超时过短可能在弱网中反复重连。保留期限越长，连接和缓存占用也可能越久。", "Reconnect uses jittered backoff; the maximum must be at least the minimum. Client offline retention and server session retention both affect recovery. Heartbeats detect lost peers; overly short timeouts can cause repeated reconnects on poor networks. Longer retention may keep connections and buffers allocated longer."],
  ["quic-mode quic-initial-packet-bytes quic-stream-window quic-connection-window quic-stream-buffer quic-replay-bytes quic-receive-bytes buffer-bytes memory-budget-bytes max-sessions max-streams", "窗口、业务队列与重放缓存分别约束不同阶段的数据占用。增大单项不能保证更高吞吐，还受连接窗口、并发数与进程总内存预算约束。0 的含义以当前参数说明为准。根据带宽时延积和内存余量调节，同时检查丢包、时延和双向吞吐。", "Windows, business queues and replay buffers constrain different stages of data handling. Increasing one limit does not guarantee throughput; connection windows, concurrency and process memory budget also constrain it. Interpret zero according to each parameter's description. Tune for bandwidth-delay product and available memory while checking loss, latency and bidirectional throughput."],
  ["noise-interval noise-interval-min noise-interval-max noise-min-bytes noise-max-bytes noise-traffic noise-idle noise-empty noise-idle-after", "固定间隔与随机间隔按说明选择，随机上下限需成对配置且顺序合法；负载大小上下限也须匹配。业务、空闲和空隧道开关决定发送时机。WS/WSS 的大小为每批负载，QUIC 为每秒噪音预算；与 VPN 白噪音独立，不替代心跳。", "Choose fixed or random intervals as described; random bounds must be configured together in valid order, as must payload size bounds. Traffic, idle and empty-tunnel switches select send conditions. WS/WSS sizes are per batch; QUIC sizes are per-second padding budgets. Proxy padding is separate from VPN padding and does not replace heartbeats."],
  ["admin-config admin_enabled admin-enabled admin_listen admin_web_dir admin_tls_cert admin_tls_key listen tls-cert tls-key", "管理配置文件决定管理服务参数来源；客户端使用独立管理监听，服务端管理页面与代理 HTTP/HTTPS 监听共用。HTTPS 证书和私钥成对配置。修改管理地址或 TLS 后，下次访问需使用新地址与协议，当前管理连接可能断开。", "The management configuration file selects the source of management settings. Clients use a separate management listener; servers share the proxy HTTP/HTTPS listener. Configure HTTPS certificate and key together. Address or TLS changes require the new URL on subsequent access and may disconnect the current management session."],
  ["admin_users_file admin_session_dir admin_session_timeout admin_max_sessions admin_setup_token_file", "网页管理员账号、登录会话与首次初始化令牌分别管理身份、已登录状态和首次建号。它们与 VPN、TURN 和代理账号独立。持久化目录需要服务进程读写权限；更改会话存储或账号设置可能影响后续登录。", "Web administrator accounts, login sessions and the initial setup token manage identity, authenticated state and first-account creation respectively. They are separate from VPN, TURN and proxy accounts. Persistence directories need process read/write permission; changes may affect subsequent logins."],
  ["admin_master_ctl admin_master_socket master_command master_args master_home master_service master_type master_disable master_reuseport master_maxproc master_prefork master_status_notify master_unpriv master_chroot", "这些参数控制 acl_master 如何托管进程、传递监听和执行重启，与 VPN 转发权限分开。sgate 托管模式对进程数和监听传递有固定约束，请按校验提示设置。额外启动参数可能覆盖网页保存的值；工作目录会影响部分相对文件路径。", "These settings control acl_master process management, inherited listeners and restarts, separately from VPN forwarding permissions. sgate managed mode imposes process-count and listener constraints; follow validation hints. Extra command-line arguments may override saved Web values, and the working directory affects some relative paths."],
  ["master_stop_kill master_stop_wait master_private master_check_fds master_check_mem master_check_cpu master_check_io master_check_limit master_notify_addr master_notify_recipients master_version master_wakeup master_log master_stdout master_stderr master_env master_owner app_use_limit app_threads app_cpu_affinity app_timer_slack_us app_idle_limit app_wait_limit app_quick_abort app_reuseport app_queue_dir app_access_allow tls_cert_file tls_key_file", "这些设置由服务框架解释，分别影响运行身份、资源、监控、日志或应用生命周期。文件和目录需要相应服务身份的访问权限，框架 TLS 证书与私钥须配套。修改进程级设置应通过框架重启整个进程；仅重建 VPN 不会重新启动服务框架。", "The service framework interprets these settings for execution identity, resources, monitoring, logs and application lifecycle. Files and directories need access for the service identity; framework TLS certificates and keys must match. Process-level changes require a framework process restart; rebuilding VPN alone does not restart the framework."],
];
let parameterHelpFields = new Map();
let parameterHelpHistory = [];
function parameterHelpText(zh, en) { return sgateI18n.language() === "en" ? en : zh; }
function configParameterHelpLink(field, role = configRole) {
  const link = document.createElement("a");
  link.href = "#config-parameter-help";
  link.className = "config-parameter-help-link";
  link.dataset.parameter = field.key;
  link.setAttribute("aria-haspopup", "dialog");
  link.setAttribute("aria-controls", "config-parameter-help");
  localText(link, () => parameterHelpText("说明", "Help"));
  localAttr(link, "aria-label", () => field.key + " · " + parameterHelpText("参数说明", "Parameter help"));
  link.addEventListener("click", event => {
    event.preventDefault(); event.stopPropagation();
    parameterHelpHistory = [];
    showConfigParameterHelp(field, role);
  });
  return link;
}
function showConfigParameterHelp(field, role = configRole) {
  const dialog = $("config-parameter-help"), body = $("config-parameter-help-body");
  body.replaceChildren();
  localText($("config-parameter-help-title"), () => field.key + " · " + parameterHelpText("参数说明", "Parameter help"));
  const section = (zh, en, render) => {
    const h = document.createElement("h3"), p = document.createElement("p");
    localText(h, () => parameterHelpText(zh, en)); localText(p, render); body.append(h, p);
  };
  section("主要用途", "Purpose", () => configDescription(field, role));
  const topics = parameterHelpTopics.filter(topic => topic[0].split(" ").includes(field.key));
  if (field.key === "vpn-ice-servers-file") {
    section("配置说明", "Configuration guidance", () => parameterHelpText(
      "选择「启用 P2P，优先直连」和「自动（推荐）」时，通常留空即可。客户端用服务端提供的 STUN 地址发现公网映射。服务端启用内置 TURN 且未指定固定账号文件时，允许中转的客户端可自动获取临时凭据。直连失败后，双方允许中转且转发路径可用时可通过 VPN 服务端互访。\n\n「仅 TURN 中继」需要可用的 TURN 服务，不尝试直连。「旧版打洞」不使用 ICE。使用自定义服务后不再自动获取内置 TURN 临时凭据，清空路径并保存应用可恢复自动获取。",
      "With P2P enabled and Automatic selected, usually leave this blank. STUN discovers public mappings. Clients with relay permission can receive temporary credentials when built-in TURN is enabled without static accounts. VPN server forwarding remains available if both clients have permission and a working route.\n\nTURN only requires a TURN service and skips direct attempts. Legacy mode bypasses ICE. Custom services disable automatic TURN credentials. Clear the path, save and apply to restore automatic configuration."));
    section("JSON 文件示例", "Sample JSON file", () => parameterHelpText(
      "使用第三方服务或固定 TURN 账号时，将下列示例另存为 ice-servers.json，替换示例地址和凭据，删除不用的服务。上传后自动填入客户端上的新路径，也可填写已有文件路径。",
      "For external services or static TURN accounts, save this as ice-servers.json. Replace example endpoints and credentials and remove unused services. Upload to fill in a new client path or enter an existing path."));
    const sample = document.createElement("pre");
    sample.className = "ice-json-example";
    sample.textContent = iceJSONExample();
    body.append(sample);
    section("文件要求", "File requirements", () => parameterHelpText(
      "UTF-8 JSON 数组，最大 64 KiB，最多 8 组服务、共 16 个地址。每组 urls 为地址数组。TURN 须填写独立的 username 和 credential，请妥善保管文件。仅 turns:relay.example.com:8450?transport=tcp 这类 TLS/TCP 地址可选用 ca_file，路径相对 JSON 文件解析。上传不包含 CA 文件，请提前将 CA 放在客户端。",
      "Use a UTF-8 JSON array up to 64 KiB, with up to 8 entries and 16 URLs total. Each urls field is an array. TURN requires separate username and credential values. Keep the file private. Optional ca_file is for TLS/TCP only, e.g. turns:relay.example.com:8450?transport=tcp. Relative paths resolve beside the JSON file. Install the CA on the client separately before use."));
  } else if (topics.length) section("配置说明", "Configuration guidance", () => topics.map(topic => parameterHelpText(topic[1], topic[2])).join("\n\n"));
  if (field.default !== undefined && !field.secret) section("默认值", "Default", () => field.default === "" ? parameterHelpText("未设置", "Not set") : String(field.default));
  if (field.validation?.hint) section("格式与范围", "Format and limits", () => t(field.validation.hint));
  if (field.validation?.choices) section("可选值", "Allowed values", () => field.validation.choices.join(" / "));
  section("保存与生效", "Saving and activation", () => parameterHelpText(
    field.key.startsWith("vpn-") ? "VPN 参数可单独保存，仅检查本项格式与范围。开启组网或应用配置时再校验关联配置。支持即时生效的项目以页面标记为准，其余需应用配置；应用可能中断 VPN。命令行显式设置仍优先。" : "以页面的即时生效标记和保存提示为准；进程或框架参数可能需要应用配置或重启。命令行显式设置优先于配置文件。",
    field.key.startsWith("vpn-") ? "VPN fields can be saved independently with their own format and range checks. Dependencies are checked when enabling mesh or applying configuration. Follow the page's live-update badges; other fields require applying and may interrupt VPN. Explicit command-line settings take priority." : "Follow the live-update badges and save feedback. Process or framework settings may require applying or restarting. Explicit command-line settings take priority over configuration files."));
  const relatedKeys = [...new Set(topics.flatMap(topic => topic[0].split(" ")))];
  const related = relatedKeys.filter(key => key !== field.key && parameterHelpFields.has(key));
  section("关联参数", "Related parameters", () => parameterHelpText("以下项目用于理解配置配合关系，不表示必须同时填写或保存。只列出当前角色可配置的参数。", "These fields explain how settings work together; they do not all need to be filled or saved together. Only fields available to the current role are listed."));
  const list = document.createElement("ul"); list.className = "parameter-help-related";
  for (const key of related) {
    const target = parameterHelpFields.get(key), item = document.createElement("li"), link = document.createElement("a"), description = document.createElement("span");
    link.href = "#config-parameter-help"; link.textContent = key;
    link.addEventListener("click", event => { event.preventDefault(); parameterHelpHistory.push({field, role}); showConfigParameterHelp(target, role); });
    localText(description, () => configDescription(target, role)); item.append(link, description); list.append(item);
  }
  body.append(list);
  if (!related.length) section("关联说明", "Relationship notes", () => parameterHelpText("当前页面没有其它直接关联参数。", "No other directly related parameters are available on this page."));
  if (field.key.startsWith("vpn-peer-") || field.key.startsWith("vpn-ice-") || field.key.startsWith("vpn-turn-")) body.append(vpnICEHelpLink());
  $("config-parameter-help-back").hidden = parameterHelpHistory.length === 0;
  if (!dialog.open) dialog.showModal();
  else { const title = $("config-parameter-help-title"); title.setAttribute("tabindex", "-1"); title.focus(); }
  dialog.scrollTop = 0;
}
$("config-parameter-help-close").addEventListener("click", () => $("config-parameter-help").close());
$("config-parameter-help-back").addEventListener("click", () => {
  const previous = parameterHelpHistory.pop();
  if (previous) showConfigParameterHelp(previous.field, previous.role);
});

function revealConfigField(entry) {
  entry.reveal?.();
  for (const group of entry.groups || []) group.open = true;
  const control = entry.input || entry.controls?.[0];
  const group = control?.closest?.("details.config-group");
  if (group) group.open = true;
}

function updateNavigationRole(role) {
  const configured = role === "client" || role === "server";
  $("admin-nav").classList.toggle("sectioned-nav", configured);
  $("proxy-nav").hidden = !configured;
  $("vpn-nav").hidden = !configured;
  $("vpn-wizard-nav").hidden = !configured;
  $("vpn-online-nav").hidden = role !== "server";
  $("vpn-accounts-nav").hidden = role !== "server";
  $("vpn-diagnostics-nav").hidden = role !== "client";
  $("vpn-profiles-nav").hidden = role !== "client";
  $("vpn-certificates-nav").hidden = role !== "server";
  $("tunnel-accounts-nav").hidden = role !== "server";
}

function updateConfigSections(open = false) {
  const sectioned = configRole === "client" || configRole === "server";
  updateNavigationRole(configRole);
  const groups = Array.from($("config-fields").children);
  const sections = new Set(groups.map(group => group.configSection));
  if (!sections.has(activeConfigSection)) {
    activeConfigSection = Object.keys(configSections).find(section => sections.has(section)) || "";
  }
  for (const button of document.querySelectorAll("[data-config-section]")) {
    const section = button.dataset.configSection;
    button.hidden = !sectioned || !sections.has(section);
    const selected = !button.hidden && !$("configuration").hidden && section === activeConfigSection;
    button.classList.toggle("selected", selected);
    if (open && selected) {
      const group = button.closest?.(".nav-group");
      if (group) group.open = true;
    }
  }
  for (const group of groups) {
    const mappingsInConnection = activeConfigSection === "connection" && group.configSection === "mappings";
    group.hidden = sectioned && group.configSection !== activeConfigSection && !mappingsInConnection;
    if (sectioned && !group.hidden && (open || (group.configSection === "mappings" && $("configuration").hidden === false))) {
      group.open = true;
    }
  }
  localText($("config-heading"), () => t((sectioned && configSections[activeConfigSection]) || "服务配置"));
  localText($("save-config-label"), () => t(sectioned ? "保存全部修改" : "保存配置"));
  localText($("apply-config-label"), () => t(sectioned ? "保存全部修改并应用 ↗" : "保存并应用 ↗"));
  if (sectioned && !$("configuration").hidden) {
    localText($("page-title"), () => t(configSections[activeConfigSection] || "服务配置"));
  }
}

// 字段值由服务端解析；浏览器不解析或拼接 .cf，避免破坏引号、注释与密码。
// Address planning edits drafts only. Never infer a new cluster envelope from a node number.
function meshIPv4(value) {
  const parts=String(value).split(".");
  if(parts.length!==4||parts.some(p=>! /^(0|[1-9][0-9]{0,2})$/.test(p)||Number(p)>255))return null;
  return parts.reduce((n,p)=>n*256+Number(p),0);
}
function meshPrefix(value) {
  const parts=String(value).split("/"),ip=meshIPv4(parts[0]);
  if(parts.length!==2||ip===null||! /^(0|[1-9][0-9]?)$/.test(parts[1]))return null;
  const bits=Number(parts[1]);if(bits>32)return null;
  const size=2**(32-bits);if(ip%size)return null;
  return {start:ip,end:ip+size-1,bits};
}
function meshAddressConflicts(network,ip,nodes=[]) {
  const prefix=meshPrefix(network),addr=meshIPv4(ip),conflicts=[];
  for(const node of nodes){
    if(node.self)continue;
    const peer=meshPrefix(node.pool),peerIP=meshIPv4(node.ip);
    if((prefix&&peer&&prefix.start<=peer.end&&peer.start<=prefix.end)||
       (prefix&&peerIP!==null&&peerIP>=prefix.start&&peerIP<=prefix.end)||
       (addr!==null&&peer&&addr>=peer.start&&addr<=peer.end)||
       (addr!==null&&addr===peerIP))conflicts.push(node.id+" ("+(node.pool||node.ip)+")");
  }
  return conflicts;
}
function meshAddressPlan(envelope,number,nodes=[]) {
  const overall=meshPrefix(envelope);
  if(!overall||overall.bits!==16)return {error:t("简易分配需要规范的 /16 整体 VPN 网段；请先规划并手动设置 vpn-network，现有地址不会自动修改。")};
  if(!/^[1-9][0-9]{0,2}$/.test(String(number))||Number(number)>254)return {error:t("节点编号须为 1～254 的整数。")};
  const base=envelope.split(".").slice(0,2).join(".")+"."+Number(number);
  const network=base+".0/24",ip=base+".1",conflicts=meshAddressConflicts(network,ip,nodes);
  return {network,ip,clients:base+".2 – "+base+".254",conflicts,error:conflicts.length?t("地址与已知节点冲突：")+conflicts.join(", "):""};
}
function meshRecommendedNumber(envelope,nodes=[]) {
  for(let number=1;number<=254;number++)if(!meshAddressPlan(envelope,number,nodes).error)return number;
  return null;
}
function meshKnownNodes() { return previous?.health?.vpn?.mesh_nodes||[]; }
function renderMeshAddressPlanner(parent, fields, wizard = false) {
  const network = fields.get("vpn-mesh-network"), ip = fields.get("vpn-mesh-ip"), overall = fields.get("vpn-network");
  if (!network || !ip || !overall) return;
  const prefix = wizard ? "wizard" : "config";
  const node = (tag, className, id) => {
    const el = document.createElement(tag); el.className = className || "";
    if (id) el.id = prefix + "-mesh-" + id;
    return el;
  };
  const box = node("div", "mesh-address-planner", "address-planner");
  const title = node("h4"), header = node("div", "mesh-address-header"), mode = node("select", "", "address-mode");
  const number = node("input", "", "node-number"), simple = node("div", "mesh-address-simple", "address-simple");
  const manual = node("div", "mesh-address-manual", "address-manual"), status = node("p", "muted", "address-status");
  const preview = node("dl", "mesh-address-preview", "address-preview"), note = node("p", "muted"), limits = node("p", "muted mesh-address-limits");
  const actions = node("div", "mesh-address-actions"), numberRow = node("div", "mesh-address-number-row");
  const label = (text, input) => {
    const el = node("label"), span = node("span"); localText(span, () => t(text)); el.append(span, input); return el;
  };
  const button = (text, action, id) => {
    const b = node("button", "secondary", id); b.type = "button";
    localText(b, () => t(text)); b.addEventListener("click", action); return b;
  };
  localText(title, () => t("节点地址分配"));
  for (const [value, text] of [["simple", "简易地址分配"], ["manual", "高级手动配置"]]) {
    const option = node("option"); option.value = value; localText(option, () => t(text)); mode.append(option);
  }
  mode.value = network.input.value || ip.input.value ? "manual" : "simple";
  number.type = "number"; number.min = "1"; number.max = "254"; number.step = "1"; number.value = "1";
  const current = meshPrefix(network.input.value), envelope = meshPrefix(overall.input.value);
  if (current?.bits === 24 && envelope?.bits === 16 && current.start >= envelope.start && current.end <= envelope.end) {
    const n = (current.start - envelope.start) / 256; if (n >= 1 && n <= 254) number.value = String(n);
  }
  const readOnly = () => [overall, network, ip].some(f => f.input.disabled || f.entry?.overridden || f.readOnly) || configSaving || serviceRestarting || wizard && vpnWizard?.busy;
  const overridden = () => overall.overridden || overall.entry?.overridden;
  const planFor = () => overridden() ? {error:t("vpn-network 由命令行覆盖，请核对实际整体网段并使用高级手动配置。")} : meshAddressPlan(overall.input.value, number.value, meshKnownNodes());
  const overallValue = node("strong"), overallRow = node("div", "mesh-address-overall"), overallLabel = node("span");
  localText(overallLabel, () => t("整体 VPN 网段"));
  const locate = button("定位整体 VPN 网段", () => {
    if (wizard) showVPNWizardStep(0); else { revealConfigSection("vpn"); revealConfigField(overall); }
    overall.input.focus();
  });
  overallRow.append(overallLabel, overallValue, locate);
  const savedStatus = node("p", "muted", "address-save-status");
  savedStatus.setAttribute("aria-live", "polite");
  let filling = false;
  const previewValues = [];
  for (const [text, key] of [["本节点地址段", "vpn-mesh-network"], ["本节点 VPN IP", "vpn-mesh-ip"], ["客户端地址范围", ""]]) {
    const item = node("div"), term = node("dt"), value = node("dd"), caption = node("span"); localText(caption, () => t(text)); term.append(caption);
    if (key) { const keyLabel = node("small"); keyLabel.textContent = key; term.append(keyLabel); }
    item.append(term, value); preview.append(item); previewValues.push(value);
  }
  const update = () => {
    const isSimple = mode.value === "simple", plan = planFor();
    simple.hidden = !isSimple; manual.hidden = isSimple;
    overallValue.textContent = overall.input.value || "—";
    [plan.network, plan.ip, plan.clients].forEach((value, index) => previewValues[index].textContent = value || "—");
    localText(note, () => t(isSimple
      ? wizard ? "选择节点编号预览 /24 网段；点击“下一步”会将预览填入地址草稿，也可先点击“填入地址草稿”检查。最后保存并应用后生效。" : "选择节点编号预览地址；填入草稿后可切换高级手动配置调整，或直接保存节点地址。"
      : "直接填写本节点地址段和 VPN IP；支持 /26 等自定义子网，VPN IP 留空时使用该子网第一个可用地址。"));
    localText(status, () => isSimple ? plan.error || t("与当前已知节点无地址冲突。") : t("节点子网须位于整体 VPN 网段内，且不能与其它节点重叠；VPN IP 须属于本节点子网。"));
    status.classList.toggle("bad", isSimple && !!plan.error); fill.hidden = !isSimple; fill.disabled = readOnly() || !!plan.error;
    const previewChanged = isSimple && !plan.error && (network.input.value !== plan.network || ip.input.value !== plan.ip);
    save.disabled = readOnly() || isSimple && !!plan.error || !previewChanged && !network.dirty && !ip.dirty;
    localText(savedStatus, () => t([network, ip].some(f => f.input.value !== (f.original ?? f.entry?.original ?? "")) ? "当前地址草稿（未保存）：" : "当前已保存地址：") +
      (network.input.value || "—") + " · " + (ip.input.value || t("子网第一个可用地址")) +
      (previewChanged ? " · " + t(wizard ? "预览尚未填入；点击“下一步”会将网段和 VPN IP 填入草稿。" : "预览尚未填入；保存节点地址会同时填入并保存网段和 VPN IP。") : ""));
  };
  const recommend = button("推荐可用编号", () => {
    if (overridden()) { update(); return; }
    const value = meshRecommendedNumber(overall.input.value, meshKnownNodes());
    if (value === null) {
      localText(status, () => meshAddressPlan(overall.input.value, 1).error || t("没有可推荐的编号，请检查已知节点网段或使用高级手动配置。"));
      status.classList.toggle("bad", true); return;
    }
    number.value = String(value); update();
  }, "address-recommend");
  const fill = button("填入地址草稿", () => {
    const plan = planFor(); if (readOnly() || plan.error) { update(); return; }
    fillPlan(plan);
    update(); localText(status, () => t("已填入网段和 VPN IP 草稿；请检查后显式保存并应用。"));
  }, "address-fill");
  const fillPlan = plan => {
    filling = true;
    try {
      for (const [field, value] of [[network, plan.network], [ip, plan.ip]]) {
        field.input.value = value; field.input.dispatchEvent(new Event("input", {bubbles:true}));
      }
    } finally { filling = false; }
  };
  const save = button("保存节点地址", async () => {
    if (wizard || readOnly()) return;
    if (mode.value === "simple") {
      const plan = planFor(); if (plan.error) { update(); return; }
      fillPlan(plan);
    }
    if (!validateConfigForm(network) || !validateConfigForm(ip)) { update(); return; }
    if (!checkAddresses()) return;
    const entries = [network, ip], values = Object.fromEntries(entries.map(e => [e.key, e.input.value]));
    if (!entries.some(e => e.input.value !== e.original)) { update(); return; }
    configSaving = true; setConfigBusy(true); save.setAttribute("aria-busy", "true");
    try {
      const result = await api("config", {method:"PUT", body:JSON.stringify(configPayload(values, false))});
      revision = result.revision; updateVPNRestartPending(result);
      for (const entry of entries) { entry.original = values[entry.key]; entry.dirty = entry.input.value !== entry.original; }
      localText($("pending-label"), () => (Object.keys(configEdits()).length ? t("有未保存修改 · ") : "") + t("已保存项待应用"));
      if (result.runtime) renderRuntime(result.runtime);
      notice(() => t("节点地址已保存，应用配置后生效；其他未保存修改已保留。"));
      localText(status, () => t("节点地址已保存，应用配置后生效；其他未保存修改已保留。"));
    } catch (error) { showConfigSaveError(error); }
    finally { configSaving = false; save.setAttribute("aria-busy", "false"); setConfigBusy(serviceRestarting); update(); }
  }, "address-save");
  save.hidden = wizard; save.className = "primary";
  const checkAddresses = () => {
    const pool = meshPrefix(network.input.value), addr = meshIPv4(ip.input.value || ""), total = meshPrefix(overall.input.value);
    const valid = pool && total && pool.bits >= total.bits && pool.bits <= 30 && pool.start >= total.start && pool.end <= total.end &&
      (ip.input.value === "" || addr !== null && addr > pool.start && addr < pool.end);
    const conflicts = meshAddressConflicts(network.input.value, ip.input.value, meshKnownNodes());
    localText(status, () => !valid ? t("请检查 vpn-network、vpn-mesh-network 和 vpn-mesh-ip：节点子网须在整体范围内，VPN IP 须为节点子网内可用主机地址。") : conflicts.length ? t("地址与已知节点冲突：") + conflicts.join(", ") : t("与当前已知节点无地址冲突。"));
    status.classList.toggle("bad", !valid || !!conflicts.length);
    if (!valid && wizard) { mode.value = "manual"; simple.hidden = true; manual.hidden = false; (!pool ? network : ip).input.focus(); }
    return !!valid && !conflicts.length;
  };
  const check = button("检查当前地址冲突", checkAddresses, "address-check");
  for (const [text, field, suffix] of [["本节点地址段", network, "network"], ["本节点 VPN IP", ip, "ip"]]) {
    // Both views keep their real controls and drafts; only their layout is shared.
    const row = wizard ? field.row : node("div"), input = field.input;
    row.className = "mesh-address-manual-field"; row.replaceChildren();
    input.id = prefix + "-mesh-manual-" + suffix;
    const help = node("small", "muted", "manual-" + suffix + "-help");
    const definition = parameterHelpFields.get(field.entry?.key || field.key) || {key:field.entry?.key || field.key};
    input.placeholder = definition.example || input.placeholder || "";
    input.setAttribute("aria-describedby", help.id + " " + field.error.id);
    const heading = node("label"), caption = node("span"), keyLabel = node("small", "mesh-address-key");
    heading.htmlFor = input.id; localText(caption, () => t(text));
    caption.append(configParameterHelpLink(definition)); keyLabel.textContent = definition.key;
    heading.append(caption, keyLabel);
    if (field.overridden || field.entry?.overridden) {
      const badge = node("span", "override-badge"); localText(badge, () => t("命令行优先")); heading.append(badge);
    }
    const controls = node("div", "mesh-address-field-controls"); controls.append(input);
    if (!wizard) controls.append(field.saveButton);
    localText(help, () => configDescription(field.entry || field, configRole));
    input.addEventListener("keydown", event => { if (event.key === "Enter" && !event.isComposing) event.preventDefault(); });
    if (!wizard && input.placeholder) acceptExampleOnTab(input, input.placeholder);
    field.reveal = () => { mode.value = "manual"; update(); };
    row.append(heading, controls, help, field.error); manual.append(row);
  }
  const example = node("p", "muted mesh-address-example");
  localText(example, () => t("示例：整体网段 10.77.0.0/16，本节点地址段 10.77.0.64/26，VPN IP 10.77.0.65。其它节点使用不同且不重叠的子网。"));
  manual.append(example);
  status.setAttribute("aria-live", "polite");
  localText(limits, () => t(wizard ? "切换模式和推荐编号不修改地址；填写仅更新草稿，最后保存并应用后生效。冲突检查仅覆盖已知节点，未通告节点仍需协调地址。" : "保存节点地址仅保存 vpn-mesh-network 和 vpn-mesh-ip，不保存其他草稿，也不立即应用。保存后请应用配置；冲突检查仅覆盖已知节点。"));
  const headingContent = node("div", "mesh-address-heading"), footer = node("div", "mesh-address-footer");
  const feedback = node("div", "mesh-address-feedback");
  headingContent.append(title, overallRow); header.append(headingContent, label("地址分配方式", mode));
  numberRow.append(label("节点编号", number), recommend);
  simple.append(numberRow, preview); actions.append(fill, check, save);
  feedback.append(savedStatus, status); footer.append(feedback, actions);
  box.append(header, note, simple, manual, footer, limits); parent.append(box);
  const refresh = () => { update(); fill.hidden = mode.value !== "simple"; };
  number.addEventListener("keydown", event => { if (event.key === "Enter" && !event.isComposing) event.preventDefault(); });
  mode.addEventListener("change", refresh); number.addEventListener("input", refresh);
  for (const field of [overall, network, ip]) {
    field.input.addEventListener("input", () => {
      if (!filling) {
        const pool = meshPrefix(network.input.value), total = meshPrefix(overall.input.value);
        const n = pool && total ? (pool.start - total.start) / 256 : 0;
        if (pool?.bits === 24 && total?.bits === 16 && n >= 1 && n <= 254 &&
            (!ip.input.value || ip.input.value === network.input.value.split(".").slice(0,3).join(".") + ".1")) number.value = String(n);
        else if (field !== overall) mode.value = "manual";
      }
      refresh();
    });
    if (!wizard) field.refreshMeshAddressPlanner = refresh;
  }
  refresh();
  return {
    prepareNext() {
      if (!wizard || mode.value !== "simple") return "";
      const plan = planFor();
      if (readOnly() || plan.error) {
        update(); number.focus();
        return plan.error || t("请检查 vpn-network、vpn-mesh-network 和 vpn-mesh-ip：节点子网须在整体范围内，VPN IP 须为节点子网内可用主机地址。");
      }
      fillPlan(plan); update();
      return "";
    },
  };
}

function renderMeshConnectionGuide(parent, access, members) {
  const box=document.createElement("section"),title=document.createElement("h4"),note=document.createElement("p"),cards=document.createElement("div");
  box.className="mesh-connection-guide";cards.className="mesh-connection-cards";
  localText(title,()=>t("接收方授权配置流程"));
  localText(note,()=>t("接收方签发 KEY，主动方用它建立双向连接。仅对可信中继勾选“允许作为中继”。"));
  for(const [heading,help,entry] of [
    ["1. 允许对端接入","被连接节点登记主动连接方的节点 ID 和实际来源外网 IP，生成接入 KEY 并交给主动方。无需再为同一连接配置反向 KEY。",access],
    ["2. 主动连接","主动方填写目标节点端点及目标签发的 KEY。保存并应用后，一条连接可双向传输。",members]
  ]) {
    const card=document.createElement("div"),name=document.createElement("strong"),text=document.createElement("p");
    localText(name,()=>t(heading));localText(text,()=>t(help));
    card.append(name,text,entry.row);cards.append(card);
  }
  box.append(title,note,cards);parent.insertBefore(box,parent.children[1]||null);
}

// The server starts TURN iff at least one listener is configured. Keep that
// single source of truth for both forms, including existing TCP/TLS-only setups.
const turnListeners = ["vpn-turn-listen", "vpn-turn-tcp-listen", "vpn-turn-tls-listen"];
function renderTurnSwitch(fields, wizardPanel = null) {
  const listeners = turnListeners.map(key => fields.get(key)).filter(Boolean);
  if (!listeners.length) return;
  const entries = [...fields].filter(([key]) => key.startsWith("vpn-turn-"));
  const groups = wizardPanel ? [wizardPanel.turn] : [...new Set(entries.map(([,field]) => field.groups.at(-1)))];
  const locked = listeners.some(field => (field.entry || field).overridden);
  const box = document.createElement("div"), label = document.createElement("label");
  const toggle = document.createElement("input"), title = document.createElement("span"), note = document.createElement("p");
  box.className = "turn-control";
  toggle.id = (wizardPanel ? "wizard" : "config") + "-turn-enabled";
  toggle.type = "checkbox";
  toggle.className = "vpn-mesh-switch";
  toggle.setAttribute("role", "switch");
  toggle.disabled = locked;
  toggle.lockedByCLI = locked;
  toggle.checked = listeners.some(field => field.input.value.trim());
  localText(title, () => t("启用内置 TURN 中继服务"));
  label.append(toggle, title);
  note.id = toggle.id + "-note";
  note.className = "muted";
  toggle.setAttribute("aria-describedby", note.id);
  box.append(label, note);
  if (wizardPanel) wizardPanel.append(box, wizardPanel.turn);
  else listeners[0].groups[1].insertBefore(box, groups[0]);

  function refresh(open) {
    for (const group of groups) {
      group.hidden = !toggle.checked && !locked;
      if (open) group.open = true;
    }
    localText(note, () => locked ? t("TURN 监听由命令行覆盖，请在启动参数中调整。") :
      toggle.checked ? t("空监听框按 Tab 填入示例。请设置可达的公网 IP，放行监听和中继端口。留空账号文件可通过 P2P 控制连接下发临时凭据。保存并应用后生效。") :
      t("关闭内置 TURN 不影响 P2P 直连。直连失败时，允许中转的客户端仍可通过 VPN 服务端转发。") +
      (listeners.some(field => (field.entry || field).original) ? " " + t("保存并应用后将清空 TURN 监听地址，保留其他已保存的 TURN 参数。") : ""));
  }
  const draft = new Map();
  toggle.addEventListener("change", () => {
    if (locked) return;
    for (const [key, field] of entries) {
      const original = (field.entry || field).original;
      if (!toggle.checked) {
        draft.set(key, field.input.value);
        field.input.value = turnListeners.includes(key) ? "" : original;
      } else if (draft.has(key)) field.input.value = draft.get(key);
    }
    if (toggle.checked && !listeners.some(field => field.input.value.trim())) {
      listeners[0].input.value = "0.0.0.0:8449";
    }
    refresh(toggle.checked);
    for (const [,field] of entries) field.input.dispatchEvent(new Event("input", {bubbles:true}));
  });
  for (const [,field] of entries) {
    field.turnToggle = toggle;
    if (!wizardPanel) field.reveal = () => { field.groups.at(-1).hidden = false; };
  }
  refresh(false);
  return toggle;
}

function renderConfigFields(fields, runtime, role) {
  configRole = role || state.role || "";
  if (configRole === "client") fields = fields.filter(field => field.key !== "server");
  proxyVPNModeOverride = (runtime.cli_overrides || []).includes("vpn-mode");
  appliedVPNMode = runtime.vpn_mode || "";
  vpnConfigSupport = runtime.vpn_support || null;
  vpnProbeState = null;
  const vpnOnly = (runtime.cli_overrides || []).includes("vpn-mode") ? runtime.vpn_mode === "only" : fields.some((field) => field.key === "vpn-mode" && field.value === "only");
  if (configRole === "client" && !fields.some((field) => field.key === "proxies")) {
    fields = [...fields, { key: "proxies", kind: "proxies", mappings: [], group: "代理与通道" }];
  }
  if (configRole === "client") {
    fields = [
      ...fields.filter((field) => field.kind === "proxies"),
      ...fields.filter((field) => field.kind !== "proxies"),
    ];
    const serverIndex = fields.findIndex(field => field.key === "vpn-server");
    if (serverIndex >= 0 && fields.some(field => field.key === "vpn-mode")) {
      const [server] = fields.splice(serverIndex, 1);
      const modeIndex = fields.findIndex(field => field.key === "vpn-mode");
      fields.splice(modeIndex + 1, 0, server);
    }
    const whitelistIndex = fields.findIndex(field => field.key === "vpn-ip-whitelist");
    if (whitelistIndex >= 0) {
      const [whitelist] = fields.splice(whitelistIndex, 1);
      const anchor = fields.findIndex(field => field.key === "vpn-server");
      fields.splice(anchor >= 0 ? anchor + 1 : 0, 0, whitelist);
    }
  }
  const container = $("config-fields");
  container.replaceChildren();
  configInputs = [];
  parameterHelpFields = new Map(fields.map(field => [field.key, field]));
  vpnRestartButtons=[];
  const groups = new Map(), subgroups = new Map(), families = new Map();
  const overrides = new Set(runtime.cli_overrides || []);
  for (const field of fields) {
    const section = configRole ? configSectionForField(field) : "";
    const groupName = section && field.group === "代理与通道" ? configSections[section] : field.group;
    const groupKey = configRole + ":" + section + ":" + groupName;
    let group = groups.get(groupKey);
    if (!group) {
      group = document.createElement(section === "vpn" ? "div" : "details");
      group.className = section === "vpn" ? "config-group vpn-config-group" : "config-group";
      group.configSection = section;
      if (section !== "vpn") {
        group.open = configGroupOpen.get(groupKey) ?? false;
        group.addEventListener("toggle", () => configGroupOpen.set(groupKey, group.open));
        const summary = document.createElement("summary");
        localText(summary, () => t(groupName));
        group.append(summary);
      }
      container.append(group);
      groups.set(groupKey, group);
      if (section === "vpn") {
        const members = fields.filter(candidate => candidate.group === field.group && configSectionForField(candidate) === "vpn");
        const categories = vpnParameterSections.map(category => ({category, count:members.filter(candidate => vpnParameterSection(candidate.key) === category).length})).filter(item => item.count);
        const parents = configRole === "server" ? vpnServerParameterFamilies : [null];
        for (const family of parents) {
          const children = categories.filter(item => !family || family.categories.includes(item.category.id));
          if (!children.length) continue;
          let parent = group;
          if (family) {
            parent = document.createElement("details");
            parent.className = "config-family";
            parent.dataset.vpnFamily = family.id;
            const key = groupKey + ":family:" + family.id;
            parent.open = configGroupOpen.get(key) ?? family.id === "base";
            parent.addEventListener("toggle", () => configGroupOpen.set(key, parent.open));
            const heading = document.createElement("summary");
            localText(heading, () => t(family.title) + " (" + children.reduce((sum,item) => sum + item.count,0) + ")");
            const description = document.createElement("p"); description.className="config-family-description";
            localText(description, () => t(family.description));
            parent.append(heading,description);group.append(parent);
            families.set(groupKey + ":" + family.id,parent);
          }
          for (const {category,count} of children) {
            const subgroup = document.createElement("details");
            subgroup.className = "config-subgroup";
            subgroup.dataset.vpnCategory = category.id;
            const key = groupKey + ":" + category.id;
            subgroup.open = configGroupOpen.get(key) ?? category.id === "basic";
            subgroup.addEventListener("toggle", () => configGroupOpen.set(key, subgroup.open));
            const heading = document.createElement("summary");
            localText(heading, () => t(category.title) + " (" + count + ")");
            subgroup.append(heading);
            if (["peers", "turn-listeners", "turn-auth"].includes(category.id)) subgroup.append(vpnICEHelpLink());
            parent.append(subgroup);
            subgroups.set(key, subgroup);
          }
        }
      }
    }
    const subgroup = section === "vpn" ? subgroups.get(groupKey + ":" + vpnParameterSection(field.key).id) : null;
    const family = section === "vpn" && configRole === "server" ? families.get(groupKey + ":" + vpnParameterFamily(vpnParameterSection(field.key).id).id) : null;
    if (field.kind === "proxies") {
      renderProxyMappings(group, field, overrides.has("proxies") || overrides.has("proxies-file"), configRole === "client" && vpnOnly);
      configInputs.at(-1).section = section;
      continue;
    }
    const row = document.createElement("div");
    row.className = "config-row";
    const label = document.createElement("label");
    const id = "config-option-" + configInputs.length;
    label.htmlFor = id;
    const name = document.createElement("span");
    const meshFiles = ["vpn-mesh-access-file","vpn-mesh-members-file"];
    const inCard = configRole==="server" && meshFiles.includes(field.key) && meshFiles.every(key=>fields.some(f=>f.key===key));
    name.className = "config-key";
    localText(name, () => inCard ? t("文件路径") : field.key.startsWith("vpn-host-services-") ? t(({"vpn-host-services-enabled":"允许 VPN 内网访问本机服务","vpn-host-services-sources":"允许的来源节点","vpn-host-services-ports":"允许的服务端口"})[field.key]) + " (" + field.key + ")" : field.key === "vpn-mesh-enabled" ? t("开启服务节点组网") + " (vpn-mesh-enabled)" : field.key === "vpn-ip-whitelist"
      ? t("IP 直连白名单")
      : configRole === "client" && field.key === "username"
      ? t("服务端账号") + " (username)"
      : configRole === "client" && field.key === "password"
        ? t("服务端密码") + " (password)" : field.key);
    const description = document.createElement("small");
    description.id = id + "-help";
    localText(description, () => (configDescription(field, configRole) +
      ((field.key.startsWith("vpn-mesh-") || field.key.startsWith("vpn-turn-") || field.key === "vpn-peer-listen" || field.key === "vpn-peer-advertise") && field.default !== undefined
        ? " · " + t("默认值：") + (field.default === "" ? t("未设置") : field.default) + (field.example ? " · " + t("示例：") + field.example : "") : "") +
      (field.validation?.hint ? " · " + t(field.validation.hint) : "") +
      (["noise-min-bytes", "noise-max-bytes"].includes(field.key)
        ? t(" · WS/WSS 为每批负载字节；QUIC 为每秒噪音负载字节，小帧平滑发送，每条隧道独立计速。")
        : "")));
    name.append(configParameterHelpLink(field));
    label.append(name, description);
    if (inCard) description.hidden = true;
    const overridden = overrides.has(field.key === "admin_enabled" ? "admin-enabled" : field.key);
    if (overridden) {
      const badge = document.createElement("span");
      badge.className = "override-badge";
      localText(badge, () => t("命令行优先"));
      label.append(badge);
    }
    if (field.validation?.live) {
      const badge = document.createElement("span");
      badge.className = "live-badge";
      localText(badge, () => field.key === "vpn-server" ? (overridden ? t("保存后自动重连 · 命令行已覆盖") : t("保存后自动重连")) : overridden ? t("支持即时生效 · 命令行已覆盖") : t("保存后立即生效"));
      localAttr(badge, "title", () => field.key === "vpn-server" ? t("保存后切换 VPN 服务端或协议，现有业务连接会断开；已停止的 VPN 不会自动启动，命令行覆盖仍优先。") : t("同步写入配置文件，无需重启代理；命令行显式参数优先。"));
      label.append(badge);
    }
    if(field.key.startsWith("vpn-") && !field.validation?.live){
      const badge=document.createElement("span");badge.className="override-badge";
      localText(badge,()=>t("应用后生效"));
      localAttr(badge,"title",()=>t("需要应用配置并重建 VPN，可能中断现有连接。"));
      label.append(badge);
    }
    const boolean =
      field.validation?.type === "boolean" ||
      (!field.validation &&
        !field.secret &&
        /^(admin_enabled|master_|app_)/.test(field.key) &&
        ["true", "false", "yes", "no", "y", "n"].includes(field.value));
    const meshSwitch = ["vpn-mesh-enabled","vpn-host-services-enabled"].includes(field.key);
    const input = document.createElement(!meshSwitch && (boolean || field.validation?.choices) ? "select" : "input");
    if (meshSwitch) {
      input.type = "checkbox";
      input.className = "vpn-mesh-switch";
      input.setAttribute("role", "switch");
      input.checked = /^(true|1|t)$/i.test(field.value);
    } else if (boolean || field.validation?.choices) {
      const values =
        field.validation?.choices ||
        (["true", "false"].includes(field.value)
          ? ["true", "false"]
          : ["yes", "no"].includes(field.value)
            ? ["yes", "no"]
            : ["y", "n"]);
      for (const value of values) {
        const option = document.createElement("option");
        option.value = value;
        localText(option, () => (value +
          (boolean
            ? ["true", "yes", "y", "1", "t", "T", "TRUE", "True"].includes(value)
              ? t("（是）")
              : t("（否）")
            : field.key === "vpn-mode"
              ? " · " + t(({disabled: "关闭", both: "代理与 VPN 共存", only: "仅 VPN",auto:"优先直连",relay:"通过服务端中转"})[value] || value)
              : field.key === "quic-mode"
                ? " · " + t(value === "native" ? "原生多流" : "旧版单流")
                : "")));
        input.append(option);
      }
    } else {
      input.type = field.secret ? "password" : "text";
      input.autocomplete = "off";
      input.spellcheck = false;
    }
    input.id = id;
    input.name = field.key;
    if ((field.key.startsWith("vpn-mesh-") || field.key.startsWith("vpn-turn-")) && field.example) input.placeholder = field.example;
    if (turnListeners.includes(field.key) && input.placeholder) acceptExampleOnTab(input, input.placeholder, () => !overridden);
    if (field.key === "vpn-ip-whitelist") {
      localAttr(input, "placeholder", () => t("例如：192.0.2.10,198.51.100.0/24,203.0.113.10-203.0.113.20"));
    }
    input.setAttribute("aria-describedby", description.id);
    input.value = field.secret ? "" : field.value;
    if (field.secret) localAttr(input, "placeholder", () => t("已隐藏 · 不修改则保留原值"));
    const saveButton = document.createElement("button");
    saveButton.type = "button";
    saveButton.className = "secondary config-save";
    saveButton.innerHTML =
      '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h12l4 4v12a2 2 0 0 1-2 2Z"/><path d="M7 3v6h10V3M7 21v-8h10v8"/></svg>';
    localAttr(saveButton, "aria-label", () => t("保存 ") + field.key);
    const error = document.createElement("small");
    error.className = "config-error";
    error.hidden = true;
    error.id = id + "-error";
    input.setAttribute("aria-describedby", description.id + " " + error.id);
    const editor = document.createElement("div");
    editor.className = "config-editor";
    editor.append(input, error);
    const entry = {
      row, groups: subgroup ? [group, ...(family ? [family] : []), subgroup] : [group],
      rule: field.validation || {},
      error,
      key: field.key,
      section,
      input,
      saveButton,
      original: input.value,
      secret: field.secret,
      description: field.description,
      overridden,
      dirty: false,
    };
    input.addEventListener("input", () => {
      if (meshSwitch) input.value = String(input.checked);
      entry.dirty = input.value !== entry.original;
      if (entry.key === "vpn-mode") updateProxyMappingMode();
      if (entry.key.startsWith("vpn-") || ["key-file","tls-ca"].includes(entry.key)) invalidateVPNProbe();
      validateConfigForm(null, false);
      updateConfigSaveButton(entry, configSaving || serviceRestarting);
      localText($("pending-label"), () => Object.keys(configEdits()).length
        ? t("有未保存修改")
        : t("没有未保存修改"));
    });
    updateConfigSaveButton(entry);
    saveButton.addEventListener("click", () => saveConfigField(entry));
    configInputs.push(entry);
    if (configRole === "client" && field.key === "key-file") renderClientKeyEditor(editor);
    if ((configRole === "client" && field.key === "vpn-ice-servers-file" && !overridden) || configRole === "server" && ["vpn-tls-cert", "vpn-tls-key", "vpn-mesh-ca", "vpn-mesh-cert", "vpn-mesh-key", "vpn-mesh-members-file", "vpn-mesh-access-file", "vpn-turn-accounts-file"].includes(field.key)) {
      row.classList.toggle("vpn-config-file-row", true);
      renderVPNConfigFileControl(entry, editor);
    }
    if (field.key === "vpn-key-file") renderVPNConfigKeyControl(entry, editor);
    const probeMode = configRole === "client" && (field.key === "vpn-server" ||
      (field.key === "vpn-mode" && !fields.some(item => item.key === "vpn-server")))
      ? configInputs.find(item => item.key === "vpn-mode")
      : null;
    const canRestart = section === "vpn" && runtime.vpn_restart_supported && !field.validation?.live && !overridden;
    let actions = saveButton;
    if (probeMode || canRestart) {
      actions = document.createElement("div");
      actions.className = "config-row-actions";
      actions.append(saveButton);
      if (probeMode) {
        row.classList.toggle("vpn-probe-row", true);
        actions.append(renderVPNProbe(editor, probeMode));
      }
      if (canRestart) actions.append(vpnRestartButton(field.key));
    }
    row.append(label, editor, actions);
    const plannerField = configRole === "server" && ["vpn-mesh-network", "vpn-mesh-ip"].includes(field.key) &&
      ["vpn-network", "vpn-mesh-network", "vpn-mesh-ip"].every(key => fields.some(f => f.key === key));
    if (!plannerField && !inCard) (subgroup || group).append(row);
  }
  if(configRole==="server"){
    renderTurnSwitch(new Map(configInputs.map(entry => [entry.key, entry])));
    const target=configInputs.find(e=>e.key==="vpn-mesh-network")?.groups.at(-1);
    if(target)renderMeshAddressPlanner(target,new Map(configInputs.map(entry=>[entry.key,entry])));
    const members=configInputs.find(e=>e.key==="vpn-mesh-members-file"),access=configInputs.find(e=>e.key==="vpn-mesh-access-file");
    if(members&&access)renderMeshConnectionGuide(members.groups.at(-1),access,members);
  }
  updateConfigSections();
  updateProxyMappingMode();
  updateVPNRestartButtons();
}

function vpnRestartButton(key) {
  const restart = document.createElement("button");
  restart.type = "button";
  restart.disabled = true;
  restart.className = "secondary config-save";
  restart.innerHTML =
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M20 4v5h-5M20 9a8 8 0 1 0 .3 5"/></svg>';
  localAttr(restart, "aria-label", () => t("重启 VPN 使配置生效") + " · " + key);
  restart.addEventListener("click", event => {
    event.preventDefault();
    event.stopPropagation();
    if (!restart.disabled) return restartSavedVPN(key);
  });
  vpnRestartButtons.push({key, button:restart});
  return restart;
}

function updateVPNRestartButtons(busy = configSaving || serviceRestarting) {
  for (const {key, button} of vpnRestartButtons) {
    const pending = vpnRestartFields.has(key);
    button.disabled = busy || !pending || !!vpnRestartTracking;
    localAttr(button, "title", () => t(vpnRestartTracking?.fields.has(key) ? "正在确认 VPN 重启结果…" : pending
      ? "应用已保存的 VPN 参数并重启隧道；现有连接会断开，未保存修改保留。模式切换请使用保存并应用。"
      : "此配置项没有待生效的修改。"));
  }
}

function updateVPNRestartPending(result) {
  vpnRestartFields = new Set(Array.isArray(result.vpn_restart_fields) ? result.vpn_restart_fields : []);
  updateVPNRestartButtons();
}

function proxyMappingLockReason() {
  if (configRole !== "client") return "";
  const mode = configInputs.find(entry => entry.key === "vpn-mode");
  if (proxyVPNModeOverride) {
    return appliedVPNMode === "only" ? "命令行已指定仅 VPN 模式，代理映射为只读。" : "";
  }
  if (mode?.input.value === "only" && mode.dirty) {
    return "已选择仅 VPN 模式，代理映射暂为只读。恢复启用代理的模式可继续编辑。";
  }
  if (mode?.original === "only" || appliedVPNMode === "only") {
    if (mode?.dirty && mode.input.value !== "only") {
      return "已选择启用代理的模式。请保存并应用模式变更后再编辑代理映射。";
    }
    return "当前为仅 VPN 模式。以下是已保存的代理映射；应用代理模式或代理与 VPN 共存模式后可编辑。";
  }
  return "";
}

function updateProxyMappingMode(busy = configSaving || serviceRestarting) {
  const reason = proxyMappingLockReason();
  for (const entry of configInputs) {
    if (!["proxies", "proxies-file"].includes(entry.key)) continue;
    if (entry.kind === "proxies") {
      if (reason && !entry.readOnly) {
        for (const row of entry.rows) {
          row.testVersion = (row.testVersion || 0) + 1;
          row.result.hidden = true;
        }
      }
      entry.readOnly = !!reason;
      entry.controls.forEach(control => { control.disabled = busy || entry.readOnly; });
      entry.rows.forEach(row => { if (row.testing) row.testButton.disabled = true; });
      entry.updateModeHelp(reason);
    } else {
      entry.readOnly = !!reason;
      entry.input.disabled = busy || entry.readOnly;
    }
    updateConfigSaveButton(entry, busy);
  }
}

// 使用服务端下发的规则，不把配置文件原文交给浏览器解析。
function configByteLength(text) {
  let size = 0;
  for (const char of text) {
    const point = char.codePointAt(0);
    size += point <= 0x7f ? 1 : point <= 0x7ff ? 2 : point <= 0xffff ? 3 : 4;
  }
  return size;
}
function configNumber(value, type) {
  if (type === "duration") {
    const sign = value.startsWith("-") ? -1n : 1n;
    value = value.replace(/^[-+]/, "");
    if (value === "0") return 0n;
    const units = {
      ns: 1n,
      us: 1000n,
      µs: 1000n,
      μs: 1000n,
      ms: 1000000n,
      s: 1000000000n,
      m: 60000000000n,
      h: 3600000000000n,
    };
    const parts = value.matchAll(/(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)/g);
    let total = 0n,
      end = 0;
    for (const part of parts) {
      if (part.index !== end) throw new Error(t("时间需要单位，例如 500ms、1s、2m 或 1h30m"));
      const [whole, fraction = ""] = part[1].split(".");
      const scale = 10n ** BigInt(fraction.length);
      total += (BigInt((whole || "0") + fraction) * units[part[2]]) / scale;
      end += part[0].length;
    }
    if (!end || end !== value.length) throw new Error(t("时间需要单位，例如 500ms、1s、2m 或 1h30m"));
    return sign * total;
  }
  if (type === "bytes") {
    const match = /^(\d+)(KIB|MIB|KB|MB|K|M|B)?$/i.exec(value.trim());
    if (!match) throw new Error(t("大小须为整数字节数或 K/M 后缀，例如 1024、1K、10M"));
    const unit = (match[2] || "B")[0].toUpperCase();
    return BigInt(match[1]) * (unit === "M" ? 1048576n : unit === "K" ? 1024n : 1n);
  }
  if (!/^[-+]?\d+$/.test(value)) throw new Error(t("请填写整数"));
  return BigInt(value);
}
function configAddress(value, listen = false) {
  const match = /^(?:\[([^\]]+)\]|([^:\s]*)):(\d+)$/.exec(value);
  if (!match) throw new Error(t("地址须为 主机:端口，IPv6 使用 [地址]:端口"));
  const host = match[1] || match[2];
  if (!host && !listen) throw new Error(t("后端主机不能为空"));
  const port = Number(match[3]);
  if (port < (listen ? 0 : 1) || port > 65535) throw new Error(t("端口超出允许范围"));
  if (host) {
    if (match[1]) {
      try {
        new URL("http://[" + host + "]");
      } catch {
        throw new Error(t("IPv6 地址无效"));
      }
    } else if (
      host.length > 253 ||
      !host
        .replace(/\.$/, "")
        .split(".")
        .every((label) => label.length <= 63 && /^[a-z\d](?:[a-z\d-]*[a-z\d])?$/i.test(label))
    )
      throw new Error(t("主机名或 IP 地址无效"));
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host) && host.split(".").some((n) => Number(n) > 255))
      throw new Error(t("IPv4 地址无效"));
  }
  return port;
}
function configURL(value, checkAddress = true) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(t("需要有效的 ws://、wss:// 或 quic:// URL"));
  }
  if (
    !["ws:", "wss:", "quic:"].includes(url.protocol) ||
    !url.hostname ||
    url.username ||
    url.password ||
    url.hash
  )
    throw new Error(t("需要不含账号或片段的 ws://、wss:// 或 quic:// URL"));
  if (url.protocol === "quic:" && !url.port) throw new Error(t("QUIC URL 必须指定 UDP 端口"));
  if (url.port === "0") throw new Error(t("URL 端口范围为 1～65535"));
  if (!/^(wss?|quic):\/\//.test(value) || /\s/.test(value)) throw new Error(t("WebSocket URL 格式无效"));
  const addresses = checkAddress ? url.searchParams.getAll("addr") : [];
  if (addresses.length > 1) throw new Error(t("URL 不能重复指定 addr"));
  if (addresses.length) configAddress(addresses[0]);
}
function configArguments(value, options) {
  const args = value.trim().split(/\s+/);
  for (let i = 0; i < args.length; i++) {
    const match = /^--?([^=]+)(?:=(.*))?$/.exec(args[i]);
    if (!match || !Object.hasOwn(options, match[1]))
      throw new Error(t("master_args 包含未知选项或多余的位置参数"));
    const rule = options[match[1]];
    let argument = match[2];
    if (argument === undefined) argument = rule.type === "boolean" ? "true" : args[++i];
    if (argument === undefined) throw new Error(t("master_args 有选项缺少值"));
    const error = configValueError(match[1], argument, { ...rule, required: false });
    if (error) throw new Error(t("master_args 中 ") + match[1] + t("：") + error);
    if (rule.type === "proxies" && argument) {
      let mappings;
      try {
        mappings = JSON.parse(argument);
      } catch {
        throw new Error(t("master_args 的 proxies 必须为不加 shell 引号的紧凑 JSON"));
      }
      if (!Array.isArray(mappings) || mappings.length > 64)
        throw new Error(t("master_args 的映射须为数组且不超过 64 项"));
      const ports = new Set();
      for (const mapping of mappings) {
        const port = configAddress(mapping.listen, true);
        if (!port || ports.has(port)) throw new Error(t("master_args 的映射监听端口无效或重复"));
        ports.add(port);
        configURL(mapping.server);
        if (mapping.addr) configAddress(mapping.addr);
      }
    }
  }
}
function configValueError(key, value, rule = {}, values = {}) {
  if (/[\r\n\x00]/.test(value)) return t("不能包含换行或空字符");
  if (/^(master_|app_)/.test(key) && (value.includes("#") || value !== value.trim()))
    return t("框架参数不能包含 # 或首尾空白");
  if (configByteLength(value) > 4095) return t("配置项过长，模板每行最多支持 4095 字节");
  if (key === "target" && values["vpn-mode"] === "only" && !value) return "";
  if (!value) return rule.required ? t("不能为空") : "";
  try {
    if (rule.type === "arguments" && rule.options) {
      configArguments(value, rule.options);
    } else if (["integer", "bytes", "duration", "seconds"].includes(rule.type)) {
      if (rule.type === "seconds" && value === "-") return "";
      const number = configNumber(value, rule.type);
      if (
        (rule.min !== undefined && number < BigInt(rule.min)) ||
        (rule.max !== undefined && number > BigInt(rule.max))
      )
        return t("超出允许范围；") + t(rule.hint);
    } else if (rule.choices && !rule.choices.includes(value)) return t("请使用允许的选项");
    else if (["address", "listen"].includes(rule.type))
      configAddress(value, rule.type === "listen");
    else if (rule.type === "addresses")
      for (const address of value.split(",")) configAddress(address.trim());
    else if (rule.type === "vpn-url") {
      const u=new URL(value);
      if(!["udp:","quic:","tcp:","wss:"].includes(u.protocol) || u.username || u.password || u.search || u.hash || (u.pathname!=="" && u.pathname!=="/vpn") || !u.hostname)
        throw new Error(t("需要 udp://、quic://、tcp:// 或 wss://主机:端口/vpn 地址"));
      // URL omits default WSS port 443; validate the explicit authority instead.
      const authority=value.match(/^[a-z]+:\/\/([^/]+)(?:\/vpn)?$/)?.[1];
      if(!authority || !/:[0-9]+$/.test(authority)) throw new Error(t("VPN 地址必须显式指定端口"));
      configAddress(authority);
    }
    else if (rule.type === "url")
      configURL(
        value,
        !values.addr && !["false", "0", "f", "F", "FALSE", "False"].includes(values["send-addr"]),
      );
    else if (rule.type === "listeners") {
      if (value.startsWith("/")) return "";
      const ports = new Set();
      for (const address of value.split(",")) {
        let text = address.trim();
        if (/^\d+$/.test(text)) text = ":" + text;
        else text = text.replace(/\|(?=[^|]*$)/, ":");
        const port = configAddress(text, true);
        if (!port || ports.has(text))
          throw new Error(t("框架监听端口须为 1～65535，监听地址不能重复"));
        ports.add(text);
      }
    } else if (rule.type === "route" && (!value.startsWith("/") || /[?#\s]/.test(value)))
      return t("路径须以 / 开头，不含空白、查询参数或片段");
    else if (rule.type === "username" && (configByteLength(value) > 128 || /[\s\p{Cc}\p{Z}]/u.test(value)))
      return t("用户名不能超过 128 个 UTF-8 字节，且不能含空白或控制字符");
    else if (rule.type === "password" && configByteLength(value) > Number(rule.max))
      return t("密码不能超过 ") + rule.max + t(" 个 UTF-8 字节");
  } catch (error) {
    return errorText(error);
  }
  return "";
}
function setConfigError(input, error, element) {
  input.setCustomValidity?.(error);
  input.setAttribute("aria-invalid", error ? "true" : "false");
  if (element) {
    localText(element, () => error);
    element.hidden = !error;
  }
}
function configCandidate(single) {
  const values = {};
  for (const entry of configInputs) {
    const edit = !single || entry === single;
    values[entry.key] =
      entry.kind === "proxies"
        ? edit
          ? entry.read()
          : JSON.parse(entry.original)
        : edit
          ? entry.input.value
          : entry.original;
  }
  return values;
}
function configRelationErrors(values) {
  const errors = new Map();
  const has = (...keys) => keys.every((key) => Object.hasOwn(values, key));
  const fail = (keys, message) => keys.forEach((key) => errors.set(key, message));
  const number = (key, type, fallback) => configNumber(values[key], type) || fallback;
  if (has("noise-interval", "noise-interval-min", "noise-interval-max")) {
    const keys = ["noise-interval", "noise-interval-min", "noise-interval-max"];
    const [fixed, min, max] = keys.map((key) => number(key, "duration", 0n));
    if ((min || max) && (fixed || !min || max < min))
      fail(keys, t("固定间隔须为 0，随机范围须满足 0 < min ≤ max；关联项请一起修改后整页保存"));
  }
  if (has("noise-min-bytes", "noise-max-bytes")) {
    if (number("noise-min-bytes", "bytes", 1024n) > number("noise-max-bytes", "bytes", 10240n))
      fail(
        ["noise-min-bytes", "noise-max-bytes"],
        t("噪音最小值不能大于最大值；关联项请一起修改后整页保存"),
      );
  }
  if (
    has("reconnect-min", "reconnect-max") &&
    number("reconnect-min", "duration", 250000000n) >
      number("reconnect-max", "duration", 10000000000n)
  )
    fail(["reconnect-min", "reconnect-max"], t("重连最大间隔不能小于最小间隔"));
  if (has("buffer-bytes")) {
    const buffer = number("buffer-bytes", "integer", 4194304n);
    if (buffer < 16409n) fail(["buffer-bytes"], t("缓存至少为 16409 字节，或填 0 使用默认值"));
  }
  if (has("heartbeat", "heartbeat-timeout")) {
    const heartbeat = number("heartbeat", "duration", 20000000000n);
    const timeout = number("heartbeat-timeout", "duration", heartbeat * 3n);
    if (timeout <= heartbeat || timeout <= 15000000000n)
      fail(
        ["heartbeat", "heartbeat-timeout"],
        t("心跳超时须大于心跳间隔和 15s 写入超时；0 使用心跳间隔的三倍"),
      );
  }
  for (const [cert, key] of [
    ["tls-cert", "tls-key"],
    ["admin_tls_cert", "admin_tls_key"],
    ["tls_cert_file", "tls_key_file"],
  ])
    if (has(cert, key) && !!values[cert] !== !!values[key])
      fail([cert, key], t("证书与私钥路径须同时填写或同时留空"));
  if (["both","only"].includes(values["vpn-mode"]) && vpnConfigSupport?.supported === false)
    fail(["vpn-mode"], t(vpnConfigSupport.reason) + " (" + vpnConfigSupport.os + ")");
  if (has("vpn-server") && ["both","only"].includes(values["vpn-mode"]) && !values["vpn-server"])
    fail(["vpn-server"], t("VPN 模式需要独立的 VPN 服务端地址"));
  if (has("path") && (values.path === "/admin" || values.path.startsWith("/admin/")))
    fail(["path"], t("隧道路径不能占用 /admin 管理入口"));
  if (has("admin_users_file", "admin_session_dir", "admin_setup_token_file")) {
    const keys = ["admin_users_file", "admin_session_dir", "admin_setup_token_file"];
    if (new Set(keys.map((key) => values[key])).size < 3)
      fail(keys, t("账号、会话和初始化令牌的存储路径不能相同"));
  }
  if(values["vpn-mesh-network"] && /^(true|1|t)$/i.test(values["vpn-mesh-enabled"]||"")) {
    const conflicts=meshAddressConflicts(values["vpn-mesh-network"],values["vpn-mesh-ip"],meshKnownNodes());
    if(conflicts.length)for(const key of ["vpn-mesh-network","vpn-mesh-ip"])errors.set(key,t("地址与已知节点冲突：")+conflicts.join(", "));
  }
  return errors;
}
function validateConfigForm(single = null, report = true, apply = true) {
  const selected = single ? [single] : configInputs;
  const candidate = configCandidate(single);
  let first = null;
  for (const entry of selected) {
    if (entry.readOnly) continue;
    if (entry.kind === "proxies") {
      const ports = new Set();
      for (const row of entry.rows)
        for (const key of ["listen", "server", "addr"]) {
          let error = "";
          try {
            if (key === "server")
              configURL(
                row[key].value,
                !row.addr.value &&
                  !["false", "0", "f", "F", "FALSE", "False"].includes(candidate["send-addr"]),
              );
            else if (row[key].value || key === "listen") {
              const port = configAddress(row[key].value, key === "listen");
              if (key === "listen") {
                if (!port || ports.has(port))
                  throw new Error(t("映射监听端口须为 1～65535，且不能重复"));
                ports.add(port);
              }
            }
          } catch (e) {
            error = errorText(e);
          }
          setConfigError(row[key], error, row.errors?.[key]);
          if (error && !first) first = { input: row[key], key: "proxies", error };
        }
      for (const row of entry.rows) {
        const error = row.auth?.checked ? mappingCredentialError(row) : "";
        setConfigError(row.password,error,row.errors?.password);
        if (error && !first) first={input:row.password,key:"proxies",error};
      }
      if (entry.rows.length > 64 && !first) first = { key: "proxies", error: t("最多允许 64 个映射") };
    } else {
      const error =
        entry.secret && !entry.dirty
          ? ""
          : configValueError(entry.key, entry.input.value, entry.rule, candidate);
      setConfigError(entry.input, error, entry.error);
      if (error && !first) first = { ...entry, error };
    }
  }
  const turn = selected.find(entry => turnListeners.includes(entry.key) && entry.turnToggle?.checked && !entry.turnToggle.lockedByCLI);
  if (!first && turn && !turnListeners.some(key => candidate[key]?.trim())) {
    const error = t("启用 TURN 至少需要一个监听地址。");
    setConfigError(turn.input, error, turn.error);
    first = {...turn, error};
  }
  if (!first) {
    try {
      const errors = single?.key.startsWith("vpn-") || !apply
        ? new Map() : configRelationErrors(candidate);
      for (const entry of selected)
        if (errors.has(entry.key)) {
          const error = errors.get(entry.key);
          if (entry.input) setConfigError(entry.input, error, entry.error);
          if (!first) first = { ...entry, error };
        }
    } catch {
      /* 非关联编辑项的未保存草稿不阻止当前单项保存。 */
    }
  }
  if (first && report) {
    // Validation must reveal a collapsed section before focusing its control.
    revealConfigSection(first.section || configInputs.find(entry => entry.key === first.key)?.section);
    revealConfigField(first);
    notice(() => first.key + t("：") + t(first.error), true);
    first.input?.focus?.();
    first.input?.reportValidity?.();
  }
  return !first;
}

// 映射以结构化数组提交；后端负责配置文件的 JSON、引号和注释处理。
function configPayload(edits, apply) {
  const fields = { ...edits };
  const result = { fields, revision, apply };
  if (Object.prototype.hasOwnProperty.call(fields, "proxies")) {
    result.proxies = fields.proxies;
    delete fields.proxies;
  }
  return result;
}

function renderProxyMappings(group, field, overridden, readOnly = false) {
  const section = document.createElement("div");
  section.className = "proxy-editor";
  const header = document.createElement("div");
  header.className = "proxy-editor-header";
  const title = document.createElement("strong");
  localText(title, () => t("多端口代理映射"));
  title.append(configParameterHelpLink(field));
  const help = document.createElement("p");
  help.className = "muted";
  help.setAttribute("aria-live", "polite");
  const updateHelp = reason => localText(help, () => reason
    ? t(reason) + " " + configDescription(field, configRole)
    : (t("每行将一个本地端口映射到远程服务。后端地址可选，须在服务端允许列表内；没有映射时不建立代理连接。") +
    (overridden ? t(" 当前映射来源受命令行覆盖，保存配置不会移除启动时的覆盖参数。") : "") +
    " " + t("每个映射可使用独立账号密码；关闭独立认证则继承公共凭据。测试使用本行认证和地址，密钥、TLS 和 send-addr 沿用生效设置。密码不会回显，留空保留已保存密码。") +
    " " + t("配置 proxies-file 后映射保存在独立 JSON 文件；留空继续使用内联 proxies。更改文件路径时自动迁移当前映射，已有文件则加载其映射。") +
    " " + t("保存后自动在线更新映射并同步 master_service，未修改映射的连接继续保留。清空后停止全部代理映射；托管模式端口变化会自动通过 acl_master 重启客户端，并中断当前业务连接。")));
  const saveButton = document.createElement("button");
  saveButton.type = "button";
  saveButton.className = "secondary config-save";
  saveButton.innerHTML =
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h12l4 4v12a2 2 0 0 1-2 2Z"/><path d="M7 3v6h10V3M7 21v-8h10v8"/></svg>';
  localAttr(saveButton, "aria-label", () => t("保存代理映射"));
  const list = document.createElement("div");
  const add = document.createElement("button");
  const badge = document.createElement("span");
  add.type = "button";
  add.className = "secondary";
  localText(add, () => t("＋ 添加映射"));
  const entry = {
    key: "proxies",
    kind: "proxies",
    readOnly,
    saveButton,
    rows: [],
    controls: [],
    dirty: false,
  };
  entry.updateModeHelp = reason => {
    updateHelp(reason);
    badge.hidden = !!reason;
    if (entry.empty) localText(entry.empty, () => t(reason ? "没有可显示的代理映射。" : "尚未添加映射，添加后才建立代理连接。"));
  };
  entry.read = () =>
    entry.rows.map((row) => ({
      listen: row.listen.value,
      server: row.server.value,
      ...(row.addr.value ? { addr: row.addr.value } : {}),
      ...(row.allowReverse.checked ? {allow_reverse:true} : {}),
      ...(row.auth.checked ? {
        ...(row.inheritUsername && !row.username.value ? {} : {username:row.username.value}),
        ...(row.password.value || row.savedPassword ? {password:row.password.value || row.savedPassword} : {}),
      } : {}),
    }));
  const changed = () => {
    entry.dirty = JSON.stringify(entry.read()) !== entry.original;
    validateConfigForm(null, false);
    updateConfigSaveButton(entry, configSaving || serviceRestarting);
    localText($("pending-label"), () => Object.keys(configEdits()).length
      ? t("有未保存修改")
      : t("没有未保存修改"));
  };
  const draw = (values) => {
    list.replaceChildren();
    entry.rows = [];
    entry.controls = [add];
    entry.empty = null;
    if (!values.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      entry.empty = empty;
      localText(empty, () => t(entry.readOnly ? "没有可显示的代理映射。" : "尚未添加映射，添加后才建立代理连接。"));
      list.append(empty);
    }
    for (const value of values) {
      const row = document.createElement("div");
      row.className = "proxy-mapping";
      const controls = { errors: {} };
      for (const [key, name, placeholder] of [
        ["listen", t("本地监听地址"), "127.0.0.1:9001"],
        ["server", t("远程服务端地址"), t("wss://服务器:端口/tunnel")],
        ["addr", t("后端地址（可选）"), t("127.0.0.1:8080 或 域名:端口")],
      ]) {
        const label = document.createElement("label");
        localText(label, () => t(name));
        const input = document.createElement("input");
        input.type = "text";
        input.autocomplete = "off";
        input.spellcheck = false;
        input.required = key !== "addr";
        localAttr(input, "placeholder", () => t(placeholder));
        input.value = value[key] || "";
        localAttr(input, "aria-label", () => t(name));
        input.addEventListener("input", () => {
          controls.testVersion = (controls.testVersion || 0) + 1;
          if (controls.result) controls.result.hidden = true;
          changed();
        });
        controls[key] = input;
        const error = document.createElement("small");
        error.className = "config-error";
        error.hidden = true;
        controls.errors[key] = error;
        entry.controls.push(input);
        label.append(input, error);
        row.append(label);
      }
      const authLabel = document.createElement("label");
      const auth = document.createElement("input");
      auth.type = "checkbox";
      auth.checked = value.username !== undefined || value.password !== undefined;
      controls.auth = auth;
      controls.inheritUsername = value.username === undefined && value.password !== undefined;
      localText(authLabel, () => t("独立认证（关闭时继承公共账号密码）"));
      authLabel.append(auth);
      entry.controls.push(auth);
      row.append(authLabel);
      controls.savedPassword = value.password === "__SGATE_KEEP_EXISTING_PASSWORD__" ? value.password : "";
      for (const [key, name] of [["username", t("认证账号")], ["password", t("认证密码")]]) {
        const label = document.createElement("label");
        localText(label, () => t(name));
        const input = document.createElement("input");
        input.type = key === "password" ? "password" : "text";
        input.autocomplete = "off";
        input.value = key === "password" && controls.savedPassword ? "" : value[key] || "";
        localAttr(input, "placeholder", () => key === "password"
          ? controls.savedPassword ? t("留空保留原密码") : t("留空继承公共密码")
          : controls.inheritUsername ? t("留空继承公共账号") : t("留空使用旧单密码模式"));
        localAttr(input, "aria-label", () => t(name));
        controls[key] = input;
        controls.errors[key] = document.createElement("small");
        controls.errors[key].className = "config-error";
        controls.errors[key].hidden = true;
        input.addEventListener("input", () => {
          controls.auth.checked = true;
          if (key === "username") controls.inheritUsername=false;
          controls.testVersion = (controls.testVersion || 0) + 1;
          controls.result.hidden = true;
          changed();
        });
        entry.controls.push(input);
        label.append(input, controls.errors[key]);
        row.append(label);
      }
      auth.addEventListener("change", () => {
        controls.testVersion = (controls.testVersion || 0) + 1;
        controls.result.hidden = true;
        changed();
      });
      const reversePermission = document.createElement("div");
      reversePermission.className = "proxy-reverse-permission";
      const reverseLabel = document.createElement("label");
      const allowReverse = document.createElement("input");
      allowReverse.type = "checkbox";
      allowReverse.checked = value.allow_reverse === true;
      controls.allowReverse = allowReverse;
      const reverseCaption = document.createElement("span");
      localText(reverseCaption, () => t("允许服务器反向代理"));
      localAttr(allowReverse, "aria-label", () => t("允许服务器反向代理"));
      reverseLabel.append(allowReverse, reverseCaption);
      const reverseHelp = document.createElement("small");
      reverseHelp.className = "muted";
      localText(reverseHelp, () => t("默认关闭。开启后，服务器可通过本映射的通道访问客户端可达的目标服务。更改此选项并保存会重建本映射通道，断开其现有连接。"));
      allowReverse.addEventListener("change", () => {
        controls.testVersion = (controls.testVersion || 0) + 1;
        controls.result.hidden = true;
        changed();
      });
      entry.controls.push(allowReverse);
      reversePermission.append(reverseLabel, reverseHelp);
      row.append(reversePermission);
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "secondary proxy-remove";
      localText(remove, () => t("删除"));
      localAttr(remove, "aria-label", () => t("删除本地端口 ") + (value.listen || t("未填写")) + t(" 的映射"));
      remove.addEventListener("click", () => {
        if (entry.readOnly) return;
        const values = entry.read();
        values.splice(entry.rows.indexOf(controls), 1);
        draw(values);
        changed();
      });
      const test = document.createElement("button");
      test.type = "button";
      test.className = "secondary proxy-test";
      localText(test, () => controls.testing ? t("测试中…") : t("测试"));
      localAttr(test, "aria-label", () => t("测试映射连通性"));
      controls.testButton = test;
      controls.result = document.createElement("small");
      controls.result.className = "proxy-test-result";
      controls.result.setAttribute("role", "status");
      controls.result.setAttribute("aria-live", "polite");
      controls.result.hidden = true;
      test.addEventListener("click", () => testProxyMapping(controls, entry));
      const actions = document.createElement("div");
      actions.className = "proxy-actions";
      actions.append(test, remove);
      entry.controls.push(test, remove);
      entry.rows.push(controls);
      row.append(actions, controls.result);
      list.append(row);
    }
    if (entry.readOnly) entry.controls.forEach(control => { control.disabled = true; });
  };
  entry.replaceMappings = (mappings) => { draw(mappings); entry.original=JSON.stringify(entry.read());entry.dirty=false; };
  entry.saved = () => {
    for (const row of entry.rows) {
      if (!row.auth.checked) row.savedPassword="";
      else if (row.password.value) row.savedPassword="__SGATE_KEEP_EXISTING_PASSWORD__";
      row.password.value="";
    }
    entry.original=JSON.stringify(entry.read());
  };
  draw(field.mappings || []);
  entry.original = JSON.stringify(entry.read());
  add.addEventListener("click", () => {
    if (entry.readOnly) return;
    draw([...entry.read(), { listen: "", server: "", addr: "" }]);
    changed();
  });
  saveButton.addEventListener("click", () => saveConfigField(entry));
  updateConfigSaveButton(entry);
  configInputs.push(entry);
  if (field.validation?.live) {
    badge.className = "config-live";
    localText(badge, () => t("支持在线修改"));
    header.append(title, badge, saveButton);
  } else header.append(title, saveButton);
  section.append(header, help, list, add);
  group.append(section);
}

function mappingCredentialError(row) {
  const username = configValueError("username",row.username.value,{type:"username"});
  if (username) return username;
  const password=row.password.value || row.savedPassword;
  if (!password) return "";
  return configValueError("password",password,{type:"password",max:"1024"});
}

// Keep testing separate from saving: unrelated drafts and mapping overrides
// must not be submitted, persisted, or silently substituted into the probe.
async function testProxyMapping(row, entry) {
  if (row.testing || configSaving || serviceRestarting || entry?.readOnly) return;
  try {
    if (!configAddress(row.listen.value, true)) throw new Error(t("映射监听端口须为 1～65535，且不能重复"));
    configURL(row.server.value, !row.addr.value);
    if (row.addr.value) configAddress(row.addr.value);
    if (row.auth?.checked) {
      const error = mappingCredentialError(row);
      if (error) throw new Error(error);
    }
  } catch (error) {
    row.result.hidden = false;
    row.result.classList.toggle("bad", true);
    localText(row.result, () => errorText(error));
    return;
  }
  const version = row.testVersion || 0;
  row.testing = true;
  row.testButton.disabled = true;
  row.result.hidden = false;
  row.result.classList.toggle("bad", false);
  localText(row.testButton, () => row.testing ? t("测试中…") : t("测试"));
  localText(row.result, () => t("正在测试隧道和后端 TCP 连通性…"));
  try {
    const result = await api("proxy-test", {
      method: "POST",
      body: JSON.stringify({ listen: row.listen.value, server: row.server.value, addr: row.addr.value,
        ...(row.allowReverse?.checked ? {allow_reverse:true} : {}),
        ...(row.auth?.checked ? {
          ...(row.inheritUsername && !row.username.value ? {} : {username:row.username.value}),
          ...(row.password.value || row.savedPassword ? {password:row.password.value || row.savedPassword} : {}),
        } : {}) }),
    });
    if ((row.testVersion || 0) !== version) return;
    row.result.classList.toggle("bad", !result.ok);
    localText(row.result, () => (result.ok ? t("连通成功") : t("连通失败")) + " · " +
      (result.stage === "backend" ? t("后端 TCP") : result.stage === "command" ? t("测试命令") : result.stage === "config" ? t("客户端配置") : t("隧道连接")) + " · " +
      t(result.detail) +
      (result.target ? " · " + t("目标：") + result.target : "") +
      (result.error && result.error !== result.detail ? " · " + t("错误：") + t(result.error) : "") +
      " · " + result.elapsed_ms + " ms" +
      (result.test_id ? " · " + t("测试编号：") + result.test_id : ""));
  } catch (error) {
    if ((row.testVersion || 0) !== version) return;
    row.result.classList.toggle("bad", true);
    localText(row.result, () => t("测试失败：") + errorText(error));
  } finally {
    row.testing = false;
    row.testButton.disabled = configSaving || serviceRestarting || !!entry?.readOnly;
    localText(row.testButton, () => t("测试"));
  }
}

function configEdits() {
  const edits = {};
  for (const entry of configInputs) {
    if (entry.kind === "proxies") {
      if (entry.dirty) edits.proxies = entry.read();
    } else if (entry.dirty && (entry.secret || entry.input.value !== entry.original)) {
      edits[entry.key] = entry.input.value;
    }
  }
  return edits;
}

function setConfigBusy(busy) {
  updateVPNRestartButtons(busy);
  for (const entry of configInputs) {
    if (["proxies", "proxies-file"].includes(entry.key)) continue;
    entry.input.disabled = busy;
    if (entry.turnToggle) entry.turnToggle.disabled = busy || entry.turnToggle.lockedByCLI;
    updateConfigSaveButton(entry, busy);
  }
  updateProxyMappingMode(busy);
  for (const id of ["save-config", "apply-config", "reload-config"]) $(id).disabled = busy;
  updateVPNProbeButton();
  updateVPNWizardNavigation();
  for (const refresh of new Set(configInputs.map(e => e.refreshMeshAddressPlanner).filter(Boolean))) refresh();
}

function updateConfigSaveButton(entry, busy = false) {
  if (entry.keyImport) {
    for (const control of [entry.keyImport.method, entry.keyImport.secret, entry.keyImport.file]) {
      control.disabled = busy || (configRole === "client" && entry.overridden);
    }
  }
  if (entry.uploadButton) entry.uploadButton.disabled = busy ||
    (entry.dirty && entry.input.value !== entry.uploadedPath) ||
    (!!entry.keyImport && configRole === "client" && entry.overridden);
  entry.saveButton.disabled = busy || !!entry.readOnly || !entry.dirty;
  localAttr(entry.saveButton, "title", () => entry.dirty ? t("保存此项") : t("未修改"));
}

// 单项存盘不重新加载表单，其他行尚未保存的编辑与密码输入继续保留。
async function saveConfigField(entry) {
  if (configSaving || serviceRestarting || entry.readOnly) return;
  if (entry.key === "vpn-mode" && configInputs.some(item => item.readOnly && item.dirty)) {
    notice(() => t("代理映射仍有未保存的修改。请恢复启用代理的模式并先保存映射。"), true);
    return;
  }
  if (!validateConfigForm(entry)) return;
  if (
    entry.kind === "proxies"
      ? !entry.controls.every((control) => !control.reportValidity || control.reportValidity())
      : !entry.input.reportValidity()
  )
    return;
  if (
    !entry.dirty ||
    (entry.kind !== "proxies" && !entry.secret && entry.input.value === entry.original)
  ) {
    notice(() => entry.key + t(" 没有需要存盘的修改。"));
    return;
  }
  const value = entry.kind === "proxies" ? entry.read() : entry.input.value;
  configSaving = true;
  setConfigBusy(true);
  entry.saveButton.setAttribute("aria-busy", "true");
  try {
    const result = await api("config", {
      method: "PUT",
      body: JSON.stringify(configPayload({ [entry.key]: value }, false)),
    });
    revision = result.revision;
    updateVPNRestartPending(result);
    if (result.proxy_mappings) {
      const mappings = configInputs.find(item => item.kind === "proxies");
      if (mappings && mappings !== entry && !mappings.dirty) mappings.replaceMappings(result.proxy_mappings);
    }
    // 后端把框架监听与映射一起保存；只刷新关联值，保留其他行的草稿。
    for (const [key, saved] of Object.entries(result.synced_fields || {})) {
      const linked = configInputs.find((item) => item.key === key);
      if (!linked || linked.kind === "proxies" || linked.secret) continue;
      if (!linked.dirty) linked.input.value = saved;
      linked.original = saved;
      linked.dirty = linked.input.value !== saved;
      updateConfigSaveButton(linked, configSaving || serviceRestarting);
    }
    if (entry.kind === "proxies") entry.saved();
    else entry.original = entry.input.value = entry.secret ? "" : value;
    entry.dirty = false;
    const pending = result.requires_restart !== false;
    localText($("pending-label"), () => ((Object.keys(configEdits()).length ? t("有未保存修改 · ") : "") +
      (pending ? t("已保存项待应用") : t("已保存项已生效"))));
    if (result.runtime) renderRuntime(result.runtime);
    if (result.service_restart_required) await restartSavedMappings(result);
    else notice(() => configSaveMessage(result, entry.key) + t("其他未保存修改已保留。"));
  } catch (error) {
    showConfigSaveError(error,entry);
  } finally {
    configSaving = false;
    entry.saveButton.setAttribute("aria-busy", "false");
    setConfigBusy(serviceRestarting);
  }
}
function renderVPNConfigKeyControl(entry, editor) {
  const panel = document.createElement("div");
  panel.className = "vpn-config-key-import";
  const method = document.createElement("select");
  localAttr(method, "aria-label", () => t("共享密钥导入方式"));
  for (const [value, label] of [["manual", "手工输入共享密钥"], ["file", "导入共享密钥文件"]]) {
    const option = document.createElement("option");
    option.value = value;
    localText(option, () => t(label));
    method.append(option);
  }
  const secret = document.createElement("input");
  secret.type = "password";
  secret.maxLength = 64;
  secret.autocomplete = "new-password";
  secret.spellcheck = false;
  localAttr(secret, "aria-label", () => t("新的共享密钥"));
  localAttr(secret, "placeholder", () => t("输入 64 个十六进制字符"));
  const file = document.createElement("input");
  file.type = "file";
  localAttr(file, "aria-label", () => t("选择共享密钥文件"));
  const button = document.createElement("button");
  button.type = "button";
  button.className = "secondary";
  localText(button, () => t("导入共享密钥"));
  const controls = document.createElement("div");
  controls.className = "vpn-config-server-file";
  controls.append(secret, file, button);
  const clearError = () => {
    for (const input of [entry.input, secret, file]) setConfigError(input, "");
    setConfigError(entry.input, "", entry.error);
  };
  method.value = "manual";
  const updateMethod = () => {
    const manual = method.value === "manual";
    file.hidden = manual;
    secret.hidden = !manual;
    secret.value = file.value = "";
    clearError();
  };
  method.addEventListener("change", updateMethod);
  secret.addEventListener("input", clearError);
  file.addEventListener("change", clearError);
  for (const input of [secret, file]) input.setAttribute("aria-describedby", entry.error.id);
  entry.keyImport = {method, secret, file};
  entry.uploadButton = button;
  button.addEventListener("click", () => importVPNConfigKey(entry));
  panel.append(method, controls);
  editor.append(panel);
  updateMethod();
  updateConfigSaveButton(entry, configSaving || serviceRestarting);
}

async function importVPNConfigKey(entry) {
  if (configSaving || serviceRestarting || vpnAccountsBusy || !entry.keyImport ||
      (configRole === "client" && entry.overridden) ||
      (entry.dirty && entry.input.value !== entry.uploadedPath)) return;
  const {method, secret, file} = entry.keyImport;
  const selected = method.value === "file" ? file.files[0] : null;
  const target = method.value === "manual" ? secret : file;
  const server = configRole === "server", run = epoch;
  configSaving = true;
  setConfigBusy(true);
  try {
    setConfigError(target, "");
    setConfigError(entry.input, "", entry.error);
    let content = method.value === "manual" ? secret.value.trim() : "";
    if (!selected && !content) throw new Error(t("请选择密钥文件或输入共享密钥。"));
    if (selected) {
      if (selected.size > 1024) throw new Error(t("文件过大"));
      content = (await selected.text()).trim();
    }
    if (run !== epoch || !configInputs.includes(entry)) return;
    if (!/^[0-9a-f]{64}$/i.test(content)) throw new Error(t("共享密钥必须是 64 个十六进制字符"));
    let result;
    if (server) {
      const files = await api("vpn-server-files");
      if (run !== epoch || !configInputs.includes(entry)) return;
      const current = files[entry.key];
      if (!current?.revision) throw new Error(t("VPN 文件或路径已变化，或文件不可覆盖，请重新打开向导"));
      result = await api("vpn-server-files", {method:"PUT", body:JSON.stringify({
        field:entry.key, revision:current.revision, content,
      })});
    } else {
      result = await api("vpn-client-file", {method:"POST",body:JSON.stringify({kind:"key",content})});
    }
    if (run !== epoch || !configInputs.includes(entry)) return;
    entry.input.value = entry.uploadedPath = result.path;
    entry.dirty = entry.input.value !== entry.original;
    secret.value = file.value = "";
    invalidateVPNProbe();
    localText($("pending-label"), () => entry.dirty ? t("有未保存修改") : t("已保存 · 待应用"));
    notice(() => t("共享密钥已导入，请保存并应用配置。"));
  } catch (error) {
    if (run === epoch && configInputs.includes(entry)) {
      setConfigError(target, errorText(error));
      setConfigError(entry.input, errorText(error), entry.error);
      notice(() => errorText(error), true);
    }
  } finally {
    configSaving = false;
    setConfigBusy(serviceRestarting);
  }
}

// Only concrete examples opt in; instructional and secret placeholders stay untouched.
function acceptExampleOnTab(input, example, canAccept = () => true) {
  input.addEventListener("keydown", event => {
    if (event.key !== "Tab" || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey ||
        event.defaultPrevented || event.isComposing || input.value !== "" || input.disabled || input.readOnly ||
        ["password", "hidden", "file", "checkbox"].includes(input.type) || !canAccept()) return;
    input.value = typeof example === "function" ? example() : example;
    input.dispatchEvent(new Event("input", {bubbles:true}));
  });
}

let certificateView = {records:[], busy:false, request:0};
function clearCertificateManager() {
  certificateView = {records:[], busy:false, request:certificateView.request+1};
  for (const id of ["certificate-ca-list","certificate-node-list","certificate-issuer"]) $(id).replaceChildren();
  for (const id of ["certificate-ca-name","certificate-node-id","certificate-import-file"]) $(id).value="";
  for (const id of ["certificate-ca-count","certificate-node-count"]) localText($(id),()=>"");
  localText($("certificates-status"),()=>"");
  $("vpn-certificates-nav").hidden=true;
}
function certificateButton(label,action,record) {
  const button=document.createElement("button");button.type="button";button.className="secondary";
  localText(button,()=>t(label));button.disabled=certificateView.busy;
  button.addEventListener("click",()=>runCertificateAction(action,record));return button;
}
function updateCertificateBusy() {
  for (const id of ["certificates-refresh","certificate-ca-create","certificate-ca-name","certificate-issuer","certificate-node-id","certificate-node-issue","certificate-import-file","certificate-import-submit"]) $(id).disabled=certificateView.busy;
  $("certificate-node-issue").disabled=certificateView.busy||!certificateView.records.some(record=>record.kind==="ca"&&record.can_sign);
  for (const button of $("vpn-certificates").querySelectorAll?.(".certificate-card button")||[]) button.disabled=certificateView.busy;
}
function renderCertificateManager() {
  const selected=$("certificate-issuer").value;
  $("certificate-issuer").replaceChildren();
  for (const record of certificateView.records.filter(record=>record.kind==="ca"&&record.can_sign)) {
    const option=document.createElement("option");option.value=record.id;option.textContent=record.name;$("certificate-issuer").append(option);
  }
  if (certificateView.records.some(record=>record.kind==="ca"&&record.can_sign&&record.id===selected)) $("certificate-issuer").value=selected;
  for (const kind of ["ca","node"]) {
    const list=$(kind==="ca"?"certificate-ca-list":"certificate-node-list");list.replaceChildren();
    const records=certificateView.records.filter(record=>record.kind===kind);
    localText($(kind==="ca"?"certificate-ca-count":"certificate-node-count"),()=>String(records.length));
    if (!records.length) {const empty=document.createElement("p");empty.className="muted";localText(empty,()=>t(kind==="ca"?"尚无 CA，请先创建 CA 或安装统一 CA。":"尚无节点证书，可签发或导入证书包。"));list.append(empty);}
    for (const record of records) {
      const card=document.createElement("article");card.className="info-card certificate-card";
      const heading=document.createElement("div");heading.className="certificate-card-heading";
      const title=document.createElement("strong");title.textContent=kind==="node"?record.node_id:record.name;
      const badge=document.createElement("span");badge.className="certificate-badge";
      localText(badge,()=>t(kind==="node"?"节点证书":record.id==="installed"?"预置统一 CA":"本页创建的 CA"));heading.append(title,badge);
      const detail=document.createElement("p");detail.className="muted";
      localText(detail,()=>t("有效期至：")+new Date(record.expires).toLocaleString(sgateI18n.language())+(record.issuer?" · "+t("签发者：")+record.issuer:""));
      const fingerprint=document.createElement("p");fingerprint.className="certificate-fingerprint";fingerprint.textContent="SHA-256 · "+record.fingerprint;
      const actions=document.createElement("div");actions.className="certificate-card-actions";
      if (kind==="ca"&&record.can_sign) actions.append(certificateButton("备份 CA（含签名私钥）","export-ca",record));
      if (kind==="node") actions.append(certificateButton("下载节点证书包","export-node",record),certificateButton("填入本节点配置草稿","use-node",record));
      card.append(heading,detail,fingerprint,actions);list.append(card);
    }
  }
  updateCertificateBusy();
}
async function loadCertificateManager() {
  if (state.role!=="server"||certificateView.busy) return;
  const model=certificateView,request=++model.request,run=epoch;
  localText($("certificates-status"),()=>t("正在读取证书列表…"));
  try {
    const data=await api("vpn-certificates");
    if (model!==certificateView||run!==epoch||request!==model.request) return;
    model.records=data.records||[];renderCertificateManager();localText($("certificates-status"),()=>"");
  } catch(error) {if(model===certificateView&&run===epoch&&request===model.request)localText($("certificates-status"),()=>errorText(error));}
}
function saveAdminDownload(blob,filename) {
  const url=URL.createObjectURL(blob),link=document.createElement("a");link.href=url;link.download=filename;
  document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function certificateDraftFields(record) {
  const fields=new Map(configInputs.map(entry=>[entry.key,entry]));
  for (const key of ["vpn-mesh-node-id","vpn-mesh-ca","vpn-mesh-cert","vpn-mesh-key"]) {
    const field=fields.get(key);
    if (!field||field.overridden||field.readOnly) throw new Error(t("请先加载 VPN 参数并解除节点 ID 和证书参数的命令行覆盖。"));
  }
  const current=fields.get("vpn-mesh-node-id").input.value.trim();
  if (current&&current!==record.node_id) throw new Error(t("证书节点 ID 与本节点草稿不一致，请先在 VPN 参数中修改节点 ID。"));
  return fields;
}
async function runCertificateAction(action,record={}) {
  if (state.role!=="server"||certificateView.busy) return;
  const model=certificateView,run=epoch,payload={action};
  if(record.id)payload.id=record.id;
  let fields;
  try {
    if (action==="create-ca") {payload.name=$("certificate-ca-name").value.trim();if(!payload.name)throw new Error(t("请输入 CA 名称"));}
    if (action==="issue-node") {
      payload.id=$("certificate-issuer").value;payload.node_id=$("certificate-node-id").value.trim();
      if(!payload.id)throw new Error(t("请先创建或选择签发 CA"));
      if(!/^[a-z0-9][a-z0-9.-]*$/.test(payload.node_id)||payload.node_id.length>253)throw new Error(t("请先填写有效的组网节点 ID。"));
    }
    if(action==="use-node") {
      if(configSaving||serviceRestarting)throw new Error(t("配置正在保存或重启，请稍后重试。"));
      fields=certificateDraftFields(record);payload.revision=revision;
    }
    model.busy=true;++model.request;updateCertificateBusy();localText($("certificates-status"),()=>t("正在处理证书…"));
    if(action==="import-node") {
      const file=$("certificate-import-file").files?.[0];if(!file)throw new Error(t("请选择节点证书 ZIP 包"));
      if(file.size>1024*1024)throw new Error(t("证书包不能超过 1 MiB"));
      const bytes=new Uint8Array(await file.arrayBuffer());
      let text="";for(let i=0;i<bytes.length;i+=8192)text+=String.fromCharCode(...bytes.subarray(i,i+8192));payload.archive=btoa(text);
    }
    if(model!==certificateView||run!==epoch)return;
    const exporting=action==="export-node"||action==="export-ca";
    const result=await api("vpn-certificates",{method:"POST",body:JSON.stringify(payload),...(exporting?{responseType:"blob"}:{})});
    payload.archive="";
    if(model!==certificateView||run!==epoch)return;
    if(exporting) {
      saveAdminDownload(result,action==="export-ca"?"sgate-mesh-ca-"+record.id+".zip":"sgate-mesh-node-"+record.node_id+".zip");
      localText($("certificates-status"),()=>t("已下载证书包，请保密保存。"));
    } else if(action==="use-node") {
      if($("vpn-certificates").hidden===true||configSaving||serviceRestarting||payload.revision!==revision||[...fields.values()].some(entry=>!configInputs.includes(entry)))return;
      certificateDraftFields(record);
      const node=fields.get("vpn-mesh-node-id");node.input.value=result.node_id;node.input.dispatchEvent(new Event("input",{bubbles:true}));
      for(const [key,file] of Object.entries(result.files||{})) {
        if(!["vpn-mesh-ca","vpn-mesh-cert","vpn-mesh-key"].includes(key))continue;
        const field=fields.get(key);field.input.value=field.uploadedPath=file.path;field.managedFile={...file,generated:true};field.input.dispatchEvent(new Event("input",{bubbles:true}));field.dirty=field.input.value!==field.original;setConfigError(field.input,"",field.error);updateConfigSaveButton(field);
      }
      revealConfigSection("vpn");const target=fields.get("vpn-mesh-cert");revealConfigField(target);target.input.focus();
      localText($("pending-label"),()=>t("有未保存修改"));notice(()=>t("证书已填入本节点草稿，请检查后保存并应用。"));
      localText($("certificates-status"),()=>t("证书已填入本节点草稿，请检查后保存并应用。"));
    } else {
      const listing=await api("vpn-certificates");
      if(model!==certificateView||run!==epoch)return;
      model.records=listing.records||[];renderCertificateManager();
      if(action==="create-ca") {$("certificate-issuer").value=result.id;$("certificate-ca-name").value="";}
      if(action==="issue-node")$("certificate-node-id").value="";
      if(action==="import-node")$("certificate-import-file").value="";
      localText($("certificates-status"),()=>t(action==="create-ca"?"CA 已创建，可继续签发节点证书。":action==="issue-node"?"节点证书已生成，可下载证书包并导入其它节点。":"证书包已导入，可填入本节点配置草稿。"));
    }
  }catch(error){if(model===certificateView&&run===epoch)localText($("certificates-status"),()=>errorText(error));}
  finally{payload.archive="";model.busy=false;if(model===certificateView)updateCertificateBusy();}
}
$("certificates-refresh").addEventListener("click",()=>loadCertificateManager());
for(const [form,button,action] of [["certificate-ca-form","certificate-ca-create","create-ca"],["certificate-node-form","certificate-node-issue","issue-node"],["certificate-import-form","certificate-import-submit","import-node"]]) {
  $(form).addEventListener("keydown",event=>{if(event.key==="Enter"&&!event.isComposing&&event.target!==$(button))event.preventDefault();});
  $(form).addEventListener("submit",event=>{event.preventDefault();if(event.submitter===$(button))return runCertificateAction(action);});
}

let vpnManagedEditor = null;
let meshIdentityModel = null;
function meshIdentityButton(readFields, wizard = false) {
  const button = document.createElement("button"); button.type = "button"; button.className = "secondary mesh-identity-open";
  localText(button, () => t("本机生成证书 / CSR"));
  button.addEventListener("click", () => openMeshIdentity(readFields(), wizard));
  return button;
}
function openMeshIdentity(fields, wizard = false) {
  if (configSaving || serviceRestarting || !fields || state.role !== "server" || wizard && vpnWizard?.serverFilesState !== "ready") return;
  const keys = ["vpn-mesh-node-id", "vpn-mesh-ca", "vpn-mesh-cert", "vpn-mesh-key"];
  if (keys.some(key => !fields.get(key) || fields.get(key).overridden || fields.get(key).entry?.overridden)) {
    notice(() => t("请先解除节点 ID 或证书参数的命令行覆盖，再生成证书。"), true); return;
  }
  const nodeID = fields.get("vpn-mesh-node-id").input.value.trim();
  if (!/^[a-z0-9][a-z0-9.-]*$/.test(nodeID) || nodeID.length > 253) {
    notice(() => t("请先填写有效的组网节点 ID。"), true); fields.get("vpn-mesh-node-id").input.focus(); return;
  }
  meshIdentityModel = {fields, wizard: wizard ? vpnWizard : null, nodeID, run:epoch, revision:wizard ? vpnWizard.revision : revision, busy:false};
  $("mesh-identity-node").value = nodeID;
  $("mesh-identity-mode").value = "existing-ca";
  $("mesh-identity-preserve").checked = !!fields.get("vpn-mesh-ca").input.value;
  $("mesh-identity-result").hidden = true; $("mesh-identity-public").value = "";
  localText($("mesh-identity-status"), () => "");
  updateMeshIdentityMode(); $("mesh-identity").showModal();
}
function updateMeshIdentityMode() {
  const csr = $("mesh-identity-mode").value === "csr";
  const existing = $("mesh-identity-mode").value === "existing-ca";
  $("mesh-identity-preserve-row").hidden = csr || existing || !meshIdentityModel?.fields.get("vpn-mesh-ca").input.value;
  localText($("mesh-identity-help"), () => t(existing ? "使用本机 conf/mesh-authority 中的统一 CA 为当前节点 ID 签发证书，私钥不返回浏览器。所有节点应信任该 CA；请保密含 CA 私钥的专用安装包。" : csr
    ? "仅生成节点私钥和 CSR。请将 CSR 交给现有 CA 管理员签发，收到匹配证书后上传；签发前不能启用该节点组网。"
    : "将创建新的本机 CA 和匹配节点 ID 的证书。其它节点必须导入生成的 CA 公钥信任包才能互认；不会自动修改其它节点的信任。默认测试 CA 没有签名私钥，无法直接为新 ID 签发。"));
}
$("mesh-identity-mode").addEventListener("change", updateMeshIdentityMode);
$("mesh-identity-close").addEventListener("click", () => {if (!meshIdentityModel?.busy) $("mesh-identity").close();});
$("mesh-identity").addEventListener("cancel", event => {if (meshIdentityModel?.busy) event.preventDefault();});
$("mesh-identity").addEventListener("close", () => {meshIdentityModel=null; $("mesh-identity-public").value="";});
$("mesh-identity-form").addEventListener("keydown", event => {
  if (event.key === "Enter" && !event.isComposing && event.target !== $("mesh-identity-generate")) event.preventDefault();
});
$("mesh-identity-form").addEventListener("submit", async event => {
  event.preventDefault();
  const model=meshIdentityModel;
  if (event.submitter !== $("mesh-identity-generate") || !model || model.busy || configSaving || serviceRestarting) return;
  if (model.run!==epoch || model.wizard && model.wizard!==vpnWizard || model.fields.get("vpn-mesh-node-id").input.value.trim()!==model.nodeID) return;
  const mode=$("mesh-identity-mode").value;
  model.busy=configSaving=true; setConfigBusy(true);
  for (const id of ["mesh-identity-generate","mesh-identity-close","mesh-identity-mode","mesh-identity-preserve"]) $(id).disabled=true;
  localText($("mesh-identity-status"),()=>t("正在本机生成…")); $("mesh-identity-result").hidden=true;
  try {
    const result=await api("vpn-mesh-identity",{method:"POST",body:JSON.stringify({node_id:model.nodeID,mode,revision:model.revision,preserve_ca:mode==="new-ca"&&$("mesh-identity-preserve").checked,ca_path:model.fields.get("vpn-mesh-ca").input.value})});
    if (model!==meshIdentityModel || model.run!==epoch || model.wizard && model.wizard!==vpnWizard || model.fields.get("vpn-mesh-node-id").input.value.trim()!==model.nodeID) return;
    for (const [key,file] of Object.entries(result.files||{})) {
      if (!["vpn-mesh-ca","vpn-mesh-cert","vpn-mesh-key"].includes(key)) continue;
      const field=model.fields.get(key); field.input.value=file.path; field.input.dispatchEvent(new Event("input",{bubbles:true}));
      if (model.wizard) {
        model.wizard.serverFiles[key]={...file, generated:true};
        if (field.upload) field.upload.disabled=false;
        clearVPNWizardFieldError(key);
      } else {
        field.uploadedPath=file.path; field.managedFile={...file, generated:true}; field.dirty=field.input.value!==field.original;
        setConfigError(field.input,"",field.error);
      }
    }
    if (model.wizard) clearVPNWizardFieldError("vpn-mesh-node-id");
    $("mesh-identity-public").value=mode==="csr"?result.csr_pem||"":result.ca_pem||"";
    localText($("mesh-identity-public-label"),()=>t(mode==="csr"?"证书请求（CSR，可复制给 CA 管理员）":"CA 公钥信任包（请导入其它组网节点）"));
    localText($("mesh-identity-details"),()=>mode==="csr"?t("已填入待签发证书的新路径，请上传为该 CSR 签发的证书后再应用。"):
      (mode==="existing-ca" ? t("已由统一 CA 签发。") : t("CA 签名私钥仅保存在本机：")+(result.ca_key_path||"")+" · ")+t("节点证书到期：")+(result.expires||""));
    $("mesh-identity-result").hidden=false;
    localText($("mesh-identity-status"),()=>t("已生成并填入草稿，请检查后保存并应用。"));
  } catch(error) {
    if (model===meshIdentityModel) localText($("mesh-identity-status"),()=>errorText(error));
  } finally {
    model.busy=configSaving=false; setConfigBusy(serviceRestarting);
    for (const id of ["mesh-identity-generate","mesh-identity-close","mesh-identity-mode","mesh-identity-preserve"]) $(id).disabled=false;
  }
});
function renderMeshEndpoints(model, row, data) {
  const field = document.createElement("fieldset"), legend = document.createElement("legend");
  const list = document.createElement("div"), actions = document.createElement("div");
  const add = document.createElement("button"), probe = document.createElement("button"), results = document.createElement("div");
  field.className = "mesh-endpoint-field";
  actions.className = "mesh-endpoint-actions";
  localText(legend, () => t("外层端点（每行一个，最多 8 个）"));
  add.type = probe.type = "button";
  add.className = probe.className = "secondary";
  localText(add, () => "＋ " + t("添加端点"));
  localText(probe, () => t("探测连通性"));
  localAttr(probe, "aria-label", () => t("探测外层端点连通性"));
  results.className = "mesh-endpoint-results";
  results.hidden = true;
  results.setAttribute("role", "status");
  results.setAttribute("aria-live", "polite");
  row.endpointField = field;
  row.probeButton = probe;
  row.probeResults = results;
  const items = row.endpointItems = [];
  row.endpoints = () => items.map(item => item.input.value.trim()).filter(Boolean);
  row.invalidateProbe = () => {
    row.probeGeneration = (row.probeGeneration || 0) + 1;
    results.hidden = true;
  };
  function refresh() {
    add.disabled = items.length >= 8;
    items.forEach(({input, remove}, index) => {
      input.required = true;
      input.placeholder = ["quic://192.0.2.10:8447", "tcp://192.0.2.10:8447", "udp://192.0.2.10:8448", "wss://192.0.2.10:8447"][index] || "";
      remove.disabled = items.length === 1;
      localAttr(input, "aria-label", () => t("外层端点") + " " + (index + 1));
      localAttr(remove, "aria-label", () => t("删除端点") + " " + (index + 1));
    });
  }
  function insert(value, index = items.length) {
    const line = document.createElement("div"), input = document.createElement("input"), remove = document.createElement("button");
    line.className = "mesh-endpoint-controls";
    input.type = "text";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.value = value;
    input.pattern = "[^,，]+";
    remove.type = "button";
    remove.className = "secondary";
    remove.textContent = "−";
    localAttr(remove, "title", () => t("删除端点"));
    line.append(input, remove);
    list.insertBefore(line, items[index]?.line || null);
    const item = {line, input, remove};
    items.splice(index, 0, item);
    remove.addEventListener("click", () => {
      if (model.busy || items.length === 1) return;
      const pos = items.indexOf(item);
      items.splice(pos, 1);
      line.remove();
      refresh();
      row.invalidateProbe();
      items[Math.min(pos, items.length - 1)].input.focus();
    });
    acceptExampleOnTab(input, () => input.placeholder, () => !model.busy && !!input.placeholder);
    input.addEventListener("input", row.invalidateProbe);
    input.addEventListener("paste", event => {
      const text = event.clipboardData?.getData("text/plain");
      if (!text || !/[,，\n\r]/.test(text) || model.busy) return;
      event.preventDefault();
      const values = text.split(/[,，\n\r]/).map(v => v.trim()).filter(Boolean);
      if (!values.length) return;
      if (items.length + values.length - 1 > 8) {
        localText($("vpn-managed-file-status"), () => t("每个节点最多 8 个端点，本次未粘贴。"));
        return;
      }
      input.value = values[0];
      const pos = items.indexOf(item);
      values.slice(1).forEach((v, i) => insert(v, pos + i + 1));
      refresh();
      row.invalidateProbe();
      items[pos + values.length - 1].input.focus();
    });
    return input;
  }
  const initial = data.endpoints?.length ? data.endpoints : [""];
  initial.forEach(value => insert(value));
  refresh();
  add.addEventListener("click", () => {
    if (model.busy || items.length >= 8) return;
    const input = insert("");
    refresh();
    row.invalidateProbe();
    input.focus();
  });
  probe.addEventListener("click", () => probeVPNMeshRow(model, row));
  actions.append(add, probe);
  field.append(legend, list, actions);
  row.element.append(field);
}

function addVPNManagedRow(model, data = {}) {
  const row = {element:document.createElement("article"),inputs:{}};
  row.element.className="vpn-managed-row";
  const fields=model.access?[["id","节点 ID"],["ip","实际来源外网 IP"],["key","接入 KEY"],["relay","允许作为中继"]]:model.mesh?[["id","节点 ID"],["key","对端签发的身份校验 KEY"],["relay","允许作为中继"]]:[["username","用户名"],["password","密码"]];
  for(const [key,title] of fields){
    const label=document.createElement("label"),name=document.createElement("span"),input=document.createElement("input");
    localText(name,()=>t(title));input.type=key==="relay"?"checkbox":["password","key"].includes(key)?"password":"text";
    input.autocomplete=key==="password"?"new-password":"off";input.spellcheck=false;
    if(key==="relay")input.checked=!!data.relay;
    else input.value=data[key]||"";
    if(key!=="relay")input.required=key==="key"?!data.has_key:key!=="password"||!data.has_password;
    if(key==="password"){input.maxLength=1024;if(data.has_password)localAttr(input,"placeholder",()=>t("留空保留原密码"))}
    if(key==="key"){input.maxLength=64;if(data.has_key)localAttr(input,"placeholder",()=>t("留空保留原 KEY"))}
    if(key==="username"){input.maxLength=128;input.readOnly=!!data.has_password}
    if(key==="pool")input.placeholder="10.77.0.64/26";
    row.inputs[key]=input;
    if (model.mesh && key === "id") label.className = "mesh-node-id";
    if (key === "key") {
      const field = document.createElement("div"), actions = document.createElement("div"), show = document.createElement("button");
      actions.className = "mesh-key-actions"; label.append(name, input); field.append(label, actions);
      show.type = "button"; show.className = "secondary"; localText(show, () => t("显示 KEY"));
      show.addEventListener("click", async () => {
        if(model.busy||row.revealing)return;
        if(input.type==="password"&&!input.value&&data.has_key&&row.inputs.id.value.trim()===data.id){
          row.revealing=true;show.disabled=true;
          try{
            const query=Object.entries({field:model.entry.key,path:model.file.path,revision:model.file.revision,reveal_key:data.id}).map(([key,value])=>key+"="+encodeURIComponent(value)).join("&");
            const file=await api("vpn-server-files?"+query);
            if(model!==vpnManagedEditor||model.run!==epoch||model.busy||!model.rows.includes(row)||input.value||row.inputs.id.value.trim()!==data.id)return;
            const saved=(model.access?file.access:file.members)?.find(item=>item.id===data.id);
            if(!saved?.key)throw new Error(t("组网 KEY 无效或原 KEY 已变化，请重新打开文件管理。"));
            input.value=saved.key;
          }catch(error){if(model===vpnManagedEditor)notice(()=>errorText(error),true);return}
          finally{row.revealing=false;show.disabled=false}
        }
        input.type=input.type==="password"?"text":"password";
        localText(show,()=>t(input.type==="password"?"显示 KEY":"隐藏 KEY"));
      }); actions.append(show);
      if (model.access) {
        const generate = document.createElement("button"); generate.type = "button"; generate.className = "secondary"; localText(generate, () => t("生成独立 KEY"));
        generate.addEventListener("click", () => { if(model.busy)return; const bytes = new Uint8Array(32); crypto.getRandomValues(bytes); input.value = Array.from(bytes, byte => byte.toString(16).padStart(2,"0")).join(""); input.type = "text"; localText(show, () => t("隐藏 KEY")); }); actions.append(generate);
      }
      row.element.append(field);
    } else { label.append(name,input); row.element.append(label); }
  }
  if (model.mesh) {
    renderMeshEndpoints(model, row, data);
    for (const key of ["id", "key"]) row.inputs[key].addEventListener("input", row.invalidateProbe);
  }

  row.hasKey=!!data.has_key;
  row.hasPassword=!!data.has_password;
  const remove=document.createElement("button");remove.type="button";remove.className="secondary";localText(remove,()=>t("删除"));
  remove.addEventListener("click",()=>{if(model.busy)return;if(row.inputs.key)row.inputs.key.value="";if(row.inputs.password)row.inputs.password.value="";row.element.remove();model.rows=model.rows.filter(item=>item!==row)});row.element.append(remove);
  if (row.probeResults) row.element.append(row.probeResults);
  row.removeButton=remove;model.rows.push(row);$("vpn-managed-file-rows").append(row.element);
}
function meshProbeDraftFields(model) {
  return model.probeFields ? model.probeFields() : Object.fromEntries(configInputs
    .filter(entry => ["vpn-mesh-ca", "vpn-mesh-cert", "vpn-mesh-key", "vpn-network", "vpn-mesh-network"].includes(entry.key))
    .map(entry => [entry.key, entry.input.value]));
}
function appendMeshProbeFieldErrors(container, errors) {
  for (const [key, message] of Object.entries(errors || {})) {
    const entry = configInputs.find(item => item.key === key);
    if (!entry || !["vpn-network", "vpn-mesh-network", "vpn-mesh-ca", "vpn-mesh-cert", "vpn-mesh-key"].includes(key)) continue;
    const block = document.createElement("p"), detail = document.createElement("span"), locate = document.createElement("button");
    localText(detail, () => key + " · " + t(message));
    locate.type = "button"; locate.className = "secondary";
    localText(locate, () => t("定位参数") + " · " + key);
    locate.addEventListener("click", () => {
      $("vpn-managed-file").close();
      showAdminTab("configuration", entry.section || "vpn");
      revealConfigField(entry); setConfigError(entry.input, t(message), entry.error);
      entry.input.focus(); entry.input.scrollIntoView?.({block:"center"});
    });
    block.append(detail, locate); container.append(block);
  }
}
async function probeVPNMeshRow(model, row) {
  if (model !== vpnManagedEditor || model.busy || row.probing || !model.rows.includes(row)) return;
  const id = row.inputs.id.value.trim(), endpoints = row.endpoints();
  const generation = row.probeGeneration || 0;
  const draftFields = JSON.stringify(meshProbeDraftFields(model));
  const current = () => model === vpnManagedEditor && model.rows.includes(row) && model.run === epoch &&
    generation === (row.probeGeneration || 0) && id === row.inputs.id.value.trim() && JSON.stringify(endpoints) === JSON.stringify(row.endpoints()) && draftFields === JSON.stringify(meshProbeDraftFields(model));
  row.probeResults.replaceChildren(); row.probeResults.hidden = false;
  const message = render => { const text = document.createElement("p"); localText(text, render); row.probeResults.replaceChildren(); row.probeResults.append(text); };
  if (!id || !endpoints.length || endpoints.length > 8) {
    message(() => t("请填写有效节点 ID 和 1～8 个 IPv4 外层端点（QUIC、UDP、TCP 或 WSS）")); return;
  }
  const fields = meshProbeDraftFields(model);
  if(row.inputs.key?.value.trim())fields["vpn-mesh-peer-key"]=row.inputs.key.value.trim();
  row.probing = true; row.probeButton.disabled = true;
  localText(row.probeButton, () => t("探测中…"));
  message(() => t("正在由当前服务节点探测外层端点…"));
  try {
    const result = await api("vpn-mesh-probe", {method:"POST", body:JSON.stringify({id, endpoints, fields})});
    if (!current()) return;
    row.probeResults.replaceChildren();
    const list = document.createElement("ul");
    for (const target of result.results || []) {
      const item = document.createElement("li"); item.className = target.ok ? "good" : "bad";
      localText(item, () => target.endpoint + " · " + t(target.ok ? (target.address_check === "passed" ? "端点与组网地址检查通过" : "可达") : "探测未通过") + " · " + (target.stage || "transport").toUpperCase() +
        " · " + target.elapsed_ms + " ms" + (target.error ? " · " + t(target.error) : ""));
      if ((target.ok || target.address_check === "failed") && target.vpn_ip && target.node_network && target.vpn_network) {
        const addresses = document.createElement("dl"); addresses.className = "mesh-endpoint-addresses";
        for (const [title, value] of [["节点 VPN IP", target.vpn_ip], ["节点地址段", target.node_network], ["整体 VPN 网段", target.vpn_network], ...(target.local_vpn_network ? [["本节点整体 VPN 网段", target.local_vpn_network], ["本节点地址段", target.local_node_network]] : [])]) {
          const name = document.createElement("dt"), content = document.createElement("dd");
          localText(name, () => t(title)); content.textContent = value; addresses.append(name, content);
        }
        item.append(addresses);
      } else if (target.ok || target.address_check === "unavailable") {
        const unavailable = document.createElement("small");
        localText(unavailable, () => t(target.info_error || "对端未提供地址信息，可能需要升级服务端。")); item.append(unavailable);
      }
      appendMeshProbeFieldErrors(item, target.field_errors);
      list.append(item);
    }
    const note = document.createElement("small");
    localText(note, () => t("地址检查比较本节点当前填写的参数与对端运行配置，检查整体 VPN 网段一致性和双方节点网段重叠；命令行覆盖仍优先。检查通过不代表路由已连通。TCP/WSS 不验证 WebSocket 升级；探测不保存配置、不建立组网会话。"));
    row.probeResults.append(list, note);
  } catch (error) { if (current()) { message(() => errorText(error)); appendMeshProbeFieldErrors(row.probeResults, error.fieldErrors); } }
  finally { row.probing = false; row.probeButton.disabled = !!model.busy; localText(row.probeButton, () => t("探测连通性")); }
}
async function openVPNManagedFile(entry, onSaved = null, probeFields = null){
  if(configSaving||serviceRestarting)return;
  const draft=entry.managedFile?.path===entry.input.value?entry.managedFile:null;
  if(entry.dirty&&!draft){setConfigError(entry.input,t("请先保存文件路径，再打开在线编辑。"),entry.error);return}
  const run=epoch;configSaving=true;setConfigBusy(true);
  try{
    const file=await api("vpn-server-files?field="+encodeURIComponent(entry.key)+(draft?"&path="+encodeURIComponent(draft.path):""));
    if(run!==epoch||!configInputs.includes(entry))return;
    if(entry.overridden&&!file.revision)throw new Error(t("VPN 文件或路径已变化，或文件不可覆盖，请重新打开向导"));
    const model={entry,file,onSaved,probeFields,access:entry.key==="vpn-mesh-access-file",mesh:entry.key==="vpn-mesh-members-file",rows:[],busy:false,run};vpnManagedEditor=model;
    $("vpn-managed-file-rows").replaceChildren();
    localText($("vpn-managed-file-title"),()=>t(model.access?"允许对端接入 · 本节点授权":model.mesh?"主动连接":"在线管理 TURN 账号"));
    localText($("vpn-managed-file-help"),()=>t(model.access?"在被连接节点登记主动方节点 ID、实际来源外网 IP，并签发 KEY。正在使用的授权文件保存后立即在线生效，无需重启；修改或删除会断开使用旧授权的连接，其它节点不受影响。新建文件或更换路径仍需保存路径并应用。已保存 KEY 可显示，留空保留。":model.mesh?"主动连接填写目标公网端点和目标签发的 KEY；接收方只需登记接入授权，无需成员条目或反向 KEY。一条连接双向通信；若双方都主动连接，则各自签发入站 KEY。保存文件后需应用配置。":"原密码不会返回浏览器；已有账号留空保留密码。密码至少 12 字节，保存后应用或重启 VPN 生效。"));
    localText($("vpn-managed-file-add"),()=>t(model.access?"添加接入授权":model.mesh?"添加成员":"添加账号"));
    localText($("vpn-managed-file-status"),()=>file.revision?t("正在编辑已配置文件"):t("保存后创建独立文件；请再保存新路径并应用配置。"));
    const rows=model.access?file.access:model.mesh?file.members:file.users;
    for(const data of rows?.length?rows:model.mesh&&file.revision?[]:[{}])addVPNManagedRow(model,{...data,has_key:data.has_key||file.member_keys?.[data.id]});
    $("vpn-managed-file").showModal();
  }catch(error){if(run===epoch){setConfigError(entry.input,errorText(error),entry.error);notice(()=>errorText(error),true)}}
  finally{configSaving=false;setConfigBusy(serviceRestarting)}
}
$("vpn-managed-file-add").addEventListener("click",()=>{if(vpnManagedEditor&&!vpnManagedEditor.busy)addVPNManagedRow(vpnManagedEditor)});
$("vpn-managed-file-close").addEventListener("click",()=>{if(!vpnManagedEditor?.busy)$("vpn-managed-file").close()});
$("vpn-managed-file").addEventListener("cancel",event=>{if(vpnManagedEditor?.busy)event.preventDefault()});
$("vpn-managed-file").addEventListener("close",()=>{for(const row of vpnManagedEditor?.rows||[]){if(row.inputs.password)row.inputs.password.value="";if(row.inputs.key)row.inputs.key.value=""};vpnManagedEditor=null;$("vpn-managed-file-rows").replaceChildren()});
// An input's Enter key must not activate the form's default Save button.
// Keyboard activation remains available when the Save button itself is focused.
$("vpn-managed-file-form").addEventListener("keydown",event=>{
  if(event.key==="Enter"&&!event.isComposing&&event.target?.tagName==="INPUT")event.preventDefault();
});
$("vpn-managed-file-form").addEventListener("submit",async event=>{
  event.preventDefault();const model=vpnManagedEditor;if(!model||model.busy||event.submitter!==$("vpn-managed-file-save"))return;
  if(!model.rows.length&&!model.access&&!model.mesh){localText($("vpn-managed-file-status"),()=>t("至少保留一个条目。"));return}
  model.busy=configSaving=true;setConfigBusy(true);
  for(const row of model.rows){for(const input of Object.values(row.inputs))input.disabled=true;row.removeButton.disabled=true;if(row.endpointField)row.endpointField.disabled=true;if(row.probeButton)row.probeButton.disabled=true}
  for(const id of ["vpn-managed-file-add","vpn-managed-file-save","vpn-managed-file-close"])$(id).disabled=true;
  try{
    const payload={field:model.entry.key,revision:model.file.revision||"",...(model.entry.managedFile?.path===model.file.path?{path:model.file.path}:{}),...(!model.file.revision?{create:true}:{})};
    if(model.access)payload.access=model.rows.map(({inputs:i,hasKey})=>({id:i.id.value.trim(),ip:i.ip.value.trim(),...(i.relay.checked?{relay:true}:{}),key:i.key.value.trim(),keep_key:hasKey&&!i.key.value.trim()}));
    else if(model.mesh)payload.members=model.rows.map(({inputs:i,hasKey,endpoints})=>({id:i.id.value.trim(),endpoints:endpoints(),relay:i.relay.checked,key:i.key.value.trim(),keep_key:hasKey&&!i.key.value.trim()}));
    else payload.users=model.rows.map(({inputs:i,hasPassword})=>({username:i.username.value,password:i.password.value,keep_password:hasPassword&&!i.password.value}));
    const result=await api("vpn-server-files",{method:"PUT",body:JSON.stringify(payload)});
    if(model.run!==epoch||!configInputs.includes(model.entry))return;
    const entry=model.entry;entry.input.value=entry.uploadedPath=result.path;entry.dirty=entry.input.value!==entry.original;
    entry.managedFile=result;
    setConfigError(entry.input,"",entry.error);
    invalidateVPNProbe();localText($("pending-label"),()=>entry.dirty||Object.keys(configEdits()).length?t("有未保存修改"):t(result.live_applied?"接入授权已在线生效":"已保存 · 待应用"));
    model.onSaved?.(result);
    notice(()=>t(result.live_applied?"接入授权已保存并在线生效，无需重启。":"文件已保存，请保存路径并应用配置。"));$("vpn-managed-file").close();
  }catch(error){if(model===vpnManagedEditor)localText($("vpn-managed-file-status"),()=>errorText(error))}
  finally{model.busy=configSaving=false;setConfigBusy(serviceRestarting);for(const row of model.rows){for(const input of Object.values(row.inputs))input.disabled=false;row.removeButton.disabled=false;if(row.endpointField)row.endpointField.disabled=false;if(row.probeButton)row.probeButton.disabled=!!row.probing;}for(const id of ["vpn-managed-file-add","vpn-managed-file-save","vpn-managed-file-close"])$(id).disabled=false}
});

function renderVPNConfigFileControl(entry, editor) {
  const controls = document.createElement("div");
  controls.className = "vpn-config-server-file";
  const file = document.createElement("input");
  file.type = "file";
  file.hidden = true;
  const ice = entry.key === "vpn-ice-servers-file";
  file.accept = ice || ["vpn-mesh-members-file","vpn-mesh-access-file","vpn-turn-accounts-file"].includes(entry.key) ? ".json,application/json" : ".pem,.crt,.cer,.key";
  const upload = document.createElement("button");
  upload.type = "button";
  upload.className = "secondary";
  localText(upload, () => t("上传文件"));
  localAttr(upload, "aria-label", () => t("上传文件") + " · " + entry.key);
  upload.addEventListener("click", () => file.click());
  file.addEventListener("change", () => {
    const selected = file.files[0];
    file.value = "";
    if (selected) return uploadVPNConfigFile(entry, selected);
  });
  const help = document.createElement("small");
  localText(help, () => t(ice ? "留空自动获取。上传 JSON 后填入新路径，保存并应用后生效。" : "选择文件后立即上传；已有文件会被覆盖，保存并应用后生效。"));
  entry.uploadButton = upload;
  entry.uploadFile = file;
  editor.replaceChildren();
  controls.append(entry.input, upload, file);
  if (entry.key === "vpn-mesh-cert") controls.append(meshIdentityButton(() => new Map(configInputs.map(entry => [entry.key,entry]))));
  if (["vpn-mesh-members-file","vpn-mesh-access-file","vpn-turn-accounts-file"].includes(entry.key)) {
    const manage=document.createElement("button");manage.type="button";manage.className="secondary";localText(manage,()=>t(entry.key==="vpn-mesh-access-file"?"管理接入授权":entry.key==="vpn-mesh-members-file"?"管理主动连接":"在线创建 / 编辑"));
    manage.addEventListener("click",()=>openVPNManagedFile(entry));controls.append(manage);
  }
  editor.append(controls, help, entry.error);
}

async function importICEFile(selected) {
  if (selected.size > 64 * 1024) throw new Error(t("STUN/TURN 配置文件不能超过 64 KiB"));
  const run = epoch, content = await selected.text();
  if (run !== epoch) return;
  return api("vpn-client-file", {method:"POST", body:JSON.stringify({kind:"ice", content})});
}

async function uploadVPNConfigFile(entry, selected) {
  const ice = entry.key === "vpn-ice-servers-file";
  if (configSaving || serviceRestarting || vpnAccountsBusy || configRole !== (ice ? "client" : "server") ||
      (entry.dirty && entry.input.value !== entry.uploadedPath)) return;
  const run = epoch;
  configSaving = true;
  setConfigBusy(true);
  setConfigError(entry.input, "", entry.error);
  try {
    if (ice) {
      notice(() => t("正在上传…"));
      const result = await importICEFile(selected);
      if (run !== epoch || !configInputs.includes(entry)) return;
      entry.uploadedPath = entry.input.value = result.path;
      entry.input.dispatchEvent(new Event("input"));
      notice(() => t("上传完成，请保存并应用配置。"));
      return;
    }
    if (selected.size > 256 * 1024) throw new Error(t("文件过大"));
    notice(() => t("正在上传…"));
    const files = await api("vpn-server-files");
    if (run !== epoch || !configInputs.includes(entry)) return;
    const current = entry.managedFile?.path === entry.input.value ? entry.managedFile : files[entry.key];
    if (!current || (!current.revision && entry.overridden)) {
      throw new Error(t("VPN 文件或路径已变化，或文件不可覆盖，请重新打开向导"));
    }
    const content = await selected.text();
    if (run !== epoch || !configInputs.includes(entry)) return;
    const result = await api("vpn-server-files", {method:"PUT", body:JSON.stringify({
      field:entry.key, ...(current.generated && current.path ? {path:current.path} : {}), revision:current.revision || "", content,
      ...(!current.revision ? {create:true} : {}),
    })});
    if (run !== epoch || !configInputs.includes(entry)) return;
    entry.input.value = entry.uploadedPath = result.path;
    entry.managedFile = {...result, generated:current.generated};
    entry.dirty = entry.input.value !== entry.original;
    invalidateVPNProbe();
    localText($("pending-label"), () => entry.dirty||Object.keys(configEdits()).length ? t("有未保存修改") : t(result.live_applied?"接入授权已在线生效":"已保存 · 待应用"));
    notice(() => t(result.live_applied?"接入授权已保存并在线生效，无需重启。":"上传完成，请保存并应用配置。"));
  } catch (error) {
    if (run === epoch && configInputs.includes(entry)) {
      setConfigError(entry.input, errorText(error), entry.error);
      notice(() => errorText(error), true);
    }
  } finally {
    configSaving = false;
    setConfigBusy(serviceRestarting);
  }
}

function renderClientKeyEditor(editor) {
  const open = document.createElement("button");
  open.type = "button";
  open.className = "secondary";
  localText(open, () => t("修改共享密钥内容"));
  const panel = document.createElement("div");
  panel.hidden = true;
  const path = document.createElement("small");
  const input = document.createElement("input");
  input.type = "password";
  input.autocomplete = "new-password";
  input.spellcheck = false;
  localAttr(input, "aria-label", () => t("新的共享密钥"));
  localAttr(input, "placeholder", () => t("输入 64 个十六进制字符"));
  const save = document.createElement("button");
  save.type = "button";
  save.className = "secondary";
  localText(save, () => t("保存共享密钥"));
  const help = document.createElement("small");
  localText(help, () => t("密钥保存到已配置的 key-file，应用配置后生效。请确保对端使用相同密钥。"));
  panel.append(path, input, save, help);
  editor.append(open, panel);
  let keyRevision = "";
  open.addEventListener("click", async () => {
    if (!panel.hidden) {
      panel.hidden = true;
      input.value = "";
      return;
    }
    const run = epoch;
    open.disabled = true;
    try {
      const data = await api("client-key");
      if (run !== epoch) return;
      keyRevision = data.revision;
      localText(path, () => data.path);
      panel.hidden = false;
      input.focus();
    } catch (error) {
      if (run === epoch) notice(() => errorText(error), true);
    } finally {
      open.disabled = false;
    }
  });
  save.addEventListener("click", async () => {
    const key = input.value.trim();
    if (!/^[0-9a-f]{64}$/i.test(key)) {
      notice(() => t("共享密钥必须是 64 个十六进制字符"), true);
      return;
    }
    const run = epoch;
    open.disabled = save.disabled = true;
    try {
      await api("client-key", {method: "PUT", body: JSON.stringify({revision: keyRevision, key})});
      if (run !== epoch) return;
      input.value = "";
      panel.hidden = true;
      invalidateVPNProbe();
      notice(() => t("共享密钥已保存，请保存并应用配置使其生效。"));
    } catch (error) {
      if (run === epoch) notice(() => errorText(error), true);
    } finally {
      open.disabled = save.disabled = false;
    }
  });
}

function renderVPNProbe(editor,mode) {
  const button=document.createElement("button");button.type="button";button.className="secondary config-save";button.id="vpn-test-button";
  button.innerHTML =
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M3 12h4l3-7 4 14 3-7h4"/></svg>';
  const result=document.createElement("small");result.className="vpn-test-result";result.hidden=true;result.setAttribute("role","status");result.setAttribute("aria-live","polite");
  const help=document.createElement("small");help.className="muted vpn-test-help";
  localText(help,()=>t("使用当前表单测试 QUIC、证书、密钥认证及数据报回显；不保存配置、不修改系统网络，不验证完整网络转发。"));
  vpnProbeState={button,result,mode,busy:false,version:0};
  button.addEventListener("click",testVPNConnection);
  editor.append(help,result);updateVPNProbeButton();
  return button;
}
function updateVPNProbeButton() {
  const p=vpnProbeState;if(!p)return;
  p.button.disabled=p.busy||configSaving||serviceRestarting||!["both","only"].includes(p.mode.input.value);
  const label = () => t(p.busy ? "测试中…" : "测试 VPN 连接");
  localAttr(p.button, "title", label);
  localAttr(p.button, "aria-label", label);
}
function invalidateVPNProbe() {
  for (const row of vpnManagedEditor?.rows || []) if (row.probeResults) {
    row.probeGeneration = (row.probeGeneration || 0) + 1; row.probeResults.hidden = true;
  }
  const p=vpnProbeState;if(!p)return;p.version++;p.result.hidden=true;updateVPNProbeButton();
}
async function testVPNConnection() {
  const p=vpnProbeState;if(!p||p.busy||configSaving||serviceRestarting)return;
  if(!["both","only"].includes(p.mode.input.value))return;
  const fields={};const candidate=configCandidate();
  for(const entry of configInputs){
    if(!entry.input||!(entry.key.startsWith("vpn-")||["key-file","tls-ca"].includes(entry.key)))continue;
    const error=configValueError(entry.key,entry.input.value,entry.rule,candidate);
    setConfigError(entry.input,error,entry.error);
    if(error){notice(()=>entry.key+t("：")+error,true);return;}
    fields[entry.key]=entry.input.value;
  }
  const relation=configRelationErrors(candidate);
  for(const [key,error] of relation){if(key.startsWith("vpn-")){notice(()=>key+t("：")+error,true);return;}}
  const version=p.version;p.busy=true;p.result.hidden=false;p.result.classList.toggle("bad",false);updateVPNProbeButton();
  localText(p.result,()=>t("正在测试 VPN 连接、认证和数据报回显…"));
  try{
    const result=await api("vpn-test",{method:"POST",body:JSON.stringify({fields})});
    if(p!==vpnProbeState||p.version!==version)return;
    p.result.classList.toggle("bad",!result.ok);
    localText(p.result,()=>vpnTestText(result));
  }catch(error){
    if(p!==vpnProbeState||p.version!==version)return;
    p.result.classList.toggle("bad",true);localText(p.result,()=>t("VPN 测试失败")+" · "+errorText(error));
  }finally{p.busy=false;if(p===vpnProbeState)updateVPNProbeButton();}
}
function vpnTestDetail(detail) {
  const skipped = "已跳过服务端证书校验。";
  return detail?.startsWith(skipped) ? t(skipped) + t(detail.slice(skipped.length)) : t(detail);
}
function vpnTestText(result) {
  const stages={config:"客户端配置",resolve:"地址解析",udp:"UDP/DTLS 连接",quic:"QUIC/TLS 连接",tls:"TCP/TLS 连接",auth:"VPN 认证",datagram:"VPN 数据帧回显"};
  const mismatch = !result.ok && /x509: (certificate is valid for|cannot validate certificate for)/i.test(result.error || "");
  return (mismatch ? t("证书须包含所用 IP 或域名。上传 CA 或固定指纹不能替代地址校验。") + " " : "") + (result.ok?t("VPN 测试成功"):t("VPN 测试失败"))+" · "+t(stages[result.stage]||result.stage)+
    (result.detail?" · "+vpnTestDetail(result.detail):"")+(result.error?" · "+t(result.error):"")+
    (result.target?" · "+t("目标：")+result.target:"")+" · "+result.elapsed_ms+" ms"+
    (result.address_in_use?" · "+t("虚拟 IP 已有在线连接；本次测试不会中断它。") : "")+
    (result.client_limit_reached?" · "+t("服务端客户端数量已达上限，新连接可能被拒绝。") : "");
}
function setVPNPasswordVisible(input, button, visible) {
  input.type = visible ? "text" : "password";
  localText(button, () => t(visible ? "隐藏密码" : "显示密码"));
}

function bindVPNPasswordToggle(input, button) {
  button.addEventListener("click", () => setVPNPasswordVisible(input, button, input.type === "password"));
}

function hideVPNAccountPasswords() {
  setVPNPasswordVisible($("vpn-account-password"), $("vpn-account-toggle-password"), false);
  for (const button of document.querySelectorAll("#vpn-account-list button[aria-controls]")) {
    setVPNPasswordVisible($(button.getAttribute("aria-controls")), button, false);
  }
}

function renderVPNAccounts(view) {
  vpnAccountsView = view;
  const server = state.role === "server";
  localText($("vpn-accounts-path"), () => view.path + (view.blocked ? " · " + t(view.blocked) : ""));
  $("vpn-account-test-panel").hidden = server;
  localText($("vpn-accounts-help"), () => t(server
    ? "账号变更保存后立即生效。禁用、删除或更换凭据时，仅断开受影响账号的连接。"
    : "VPN 凭据保存到专用文件。重启 VPN 后加载已保存的账号。"));
  $("vpn-account-policy").hidden = !server;
  $("vpn-account-disabled").checked = $("vpn-account-no-relay").checked = false;
  $("vpn-account-tools").hidden = !server || !!view.blocked;
  $("vpn-account-empty").hidden = true;
  $("vpn-account-list").hidden = true;
  $("vpn-account-list").replaceChildren();
  const name = $("vpn-account-name"), password = $("vpn-account-password");
  name.value = server ? "" : view.accounts[0]?.username || "";
  password.value = "";
  hideVPNAccountPasswords();
  password.required = server || !view.accounts.length;
  password.minLength = server ? 6 : 0;
  setConfigError(password, "", $("vpn-account-password-error"));
  localAttr(password, "placeholder", () => password.required ? "" : t("留空保留原密码"));
  localText($("vpn-account-save"), () => server ? t("新增 VPN 账号") : t("保存 VPN 凭据"));
  $("vpn-account-form").hidden = !!view.blocked;
  if (server && !view.blocked) renderVPNAccountPage(view, vpnAccountPage);
}

function canLeaveVPNAccountEdit() {
  return !vpnAccountsBusy && (!vpnAccountDirty || window.confirm(t("将放弃未保存的账号修改，继续吗？")));
}

function iceJSONExample() {
  return JSON.stringify([
      {urls:["stun:stun.example.com:3478"]},
      {urls:["turn:relay.example.com:8449?transport=udp", "turn:relay.example.com:8449?transport=tcp"],
        username:"turn-user", credential:"replace-with-turn-password"}
    ], null, 2);
}

function renderICEGuidance(heading, hint, strategy, custom, exporting = false) {
    localText(heading, () => t("高级设置 · STUN / TURN") + " · " + t(strategy === "legacy" ? "旧版打洞" :
      strategy === "relay" ? "仅 TURN 中继" : custom ? "已指定配置文件" : "自动（推荐）"));
    localText(hint, () => t(strategy === "legacy" ? "旧版打洞不使用 ICE。要使用 STUN 或 TURN，请切换到自动。" :
      custom && exporting ? "JSON 将随配置包加密导出，导入后由客户端单独保存。使用自定义服务时不会自动获取内置 TURN 临时凭据。" :
      custom ? "已指定本机配置文件。使用自定义服务时不会自动获取内置 TURN 临时凭据。" :
      strategy === "relay" ? "仅尝试 TURN 中继，不尝试直连。请确认服务端可下发临时凭据，或指定含 TURN 地址和凭据的配置文件。" :
      "配置文件留空即可。客户端使用服务端提供的 STUN 地址发现公网映射。若服务端启用临时 TURN 授权，允许中转的账号还可自动获取凭据。"));
}

function setupBundleICE() {
  const panel = $("bundle-ice-row"), policy = $("bundle-ice"), picker = $("bundle-ice-file");
  panel.open = $("bundle-ice-example").open = false;
  $("bundle-ice-json").textContent = iceJSONExample();
  policy.value = "all";
  localText($("bundle-peer-warning"), () => configDescription({key:"vpn-peer-skip-verify"}, "client"));
  const refresh = () => {
    panel.hidden = $("bundle-peer").value !== "auto";
    $("bundle-peer-skip-row").hidden = panel.hidden;
    if (panel.hidden) $("bundle-peer-skip").checked = false;
    const legacy = policy.value === "legacy";
    $("bundle-ice-source").hidden = $("bundle-ice-example").hidden = legacy;
    if (legacy || panel.hidden) picker.value = "";
    const name = picker.files?.[0]?.name || "";
    $("bundle-ice-clear").hidden = !name;
    $("bundle-ice-name").title = name;
    localText($("bundle-ice-name"), () => name || t("留空自动获取"));
    renderICEGuidance($("bundle-ice-summary"), $("bundle-ice-hint"), policy.value, !!name, true);
  };
  $("bundle-ice-upload").onclick = () => picker.click();
  $("bundle-ice-clear").onclick = () => { picker.value = ""; refresh(); };
  $("bundle-peer").onchange = policy.onchange = picker.onchange = refresh;
  refresh();
}

function bundleOptionsText(options) {
  return Object.entries(options || {}).filter(([,value]) => value).map(([key,value]) =>
    key === "vpn-ice-servers-file" ? t("已包含 STUN/TURN 配置文件") :
    key === "vpn-peer-mode" ? t(value === "auto" ? "启用 P2P，优先直连" : "关闭 P2P，仅通过服务端中转")
      : t(vpnWizardLabels[key] || key) + " " + value).join(" · ");
}

function openVPNBundle(account, view, quick = false) {
  const dialog = $("vpn-bundle"), form = $("bundle-form"), submit = $("bundle-submit");
  const exporting = !!account, wizard = vpnWizard, run = epoch;
  const file = $("bundle-file"), code = $("bundle-code"), preview = $("bundle-preview");
  const error = $("bundle-error"), server = $("bundle-server");
  let contents = "", download, busy = false;
  form.reset();
  error.textContent = $("bundle-info").textContent = "";
  $("bundle-import").hidden = exporting;
  $("bundle-export").hidden = !exporting;
  const confirmSkip = $("bundle-confirm-skip"), confirmRow = $("bundle-confirm-row");
  confirmSkip.checked = false;
  $("bundle-result").hidden = preview.hidden = confirmRow.hidden = true;
  $("bundle-user").textContent = account?.username || "";
  const exportInputs = [server, ...["label","peer","peer-skip","ice","ice-file","ice-upload","ice-clear","mtu","dns","whitelist"].map(id => $("bundle-" + id))];
  exportInputs.forEach(el => el.disabled = false);
  $("bundle-name-row").hidden = !quick;
  if (exporting) {
    const saved = key => configInputs.find(row => row.key === key)?.original;
    $("bundle-network").textContent = saved("vpn-network") || "—";
    $("bundle-mtu").value = saved("vpn-mtu") || "1280";
    $("bundle-peer").value = "relay";
    setupBundleICE();
  }
  server.readOnly = false;
  localText($("bundle-title"), () => t(exporting ? "导出客户端配置" : "导入客户端配置"));
  const update = () => localText(submit, () => t(exporting ? (download ? "重新下载" : "生成并下载") : contents ? "确认导入" : quick ? "一键导入" : "预览配置"));
  update();
  file.onchange = code.oninput = () => {
    contents = "";
    confirmSkip.checked = false;
    preview.hidden = confirmRow.hidden = true;
    $("bundle-name-row").hidden = !quick;
    error.textContent = "";
    update();
  };
  $("bundle-close").onclick = () => dialog.close();
  dialog.oncancel = event => { if (busy) event.preventDefault(); };
  dialog.onclose = () => {
    form.reset();
    $("bundle-secret").value = contents = "";
    download = null;
    form.onsubmit = null;
  };
  form.onsubmit = async event => {
    event.preventDefault();
    if (busy || run !== epoch) return;
    busy = true;
    error.textContent = "";
    const controls = Array.from(dialog.querySelectorAll("button,input,select"));
    controls.forEach(el => el.disabled = true);
    const post = data => api("vpn-bundle", {method:"POST",body:JSON.stringify(data)});
    try {
      if (exporting) {
        if (!download) {
          const options = {"vpn-peer-mode":$("bundle-peer").value};
          if (options["vpn-peer-mode"] === "auto") options["vpn-ice-policy"] = $("bundle-ice").value;
          for (const [id,key] of [["mtu","vpn-mtu"],["dns","vpn-dns"],["whitelist","vpn-ip-whitelist"]]) {
            const value = $("bundle-" + id).value.trim();
            if (value) options[key] = value;
          }
          const selectedICE = options["vpn-peer-mode"] === "auto" && options["vpn-ice-policy"] !== "legacy" && $("bundle-ice-file").files?.[0];
          let ice;
          if (selectedICE) {
            if (selectedICE.size > 64 * 1024) throw new Error(t("STUN/TURN 配置文件不能超过 64 KiB"));
            ice = await selectedICE.text();
            if (!ice.trim()) throw new Error(t("STUN/TURN 配置文件不能为空"));
            if (!dialog.open || run !== epoch) return;
          }
          const peer_skip_verify = options["vpn-peer-mode"] === "auto" && $("bundle-peer-skip").checked || undefined;
          const data = await post({action:"export",ice,peer_skip_verify,username:account.username,revision:view.revision,
            server:server.value.trim(),name:$("bundle-label").value.trim(),options});
          if (!dialog.open || run !== epoch) return;
          download = new Blob([data.file], {type:"application/octet-stream"});
          server.readOnly = true;
          $("bundle-secret").value = data.code;
          $("bundle-result").hidden = false;
          update();
        }
        saveAdminDownload(download,"sgate-"+account.username.replace(/[^a-z0-9_-]/gi,"_")+".sgate");
        return;
      }
      if (!quick && (wizard !== vpnWizard || !wizard.profiles)) throw new Error(t("配置已变化，请重新打开向导。"));
      const selected = file.files[0];
      if (!selected || !code.value.trim()) throw new Error(t("请选择配置包并填写导入码"));
      if (selected.size > 192*1024) throw new Error(t("文件过大"));
      const input = {revision:quick ? profileRevision : wizard.profiles.revision,code:code.value.trim(),file:contents || await selected.text()};
      // Testing packages must show the endpoint and risk even for quick import.
      if (!contents && (!quick || input.file.startsWith("sgate-vpn-v3."))) {
        const data = await post({...input,action:"preview"});
        if (!dialog.open || run !== epoch) return;
        contents = input.file;
        $("bundle-info").textContent = [data.server, data.network+" · "+data.username, bundleOptionsText(data.options), data.custom_ice && t("已包含 STUN/TURN 配置文件"), "SHA-256  "+data.fingerprint].filter(Boolean).join("\n");
        confirmRow.hidden = !data.peer_skip_verify;
        if (!quick || !$("bundle-name").value.trim()) $("bundle-name").value = data.name;
        preview.hidden = $("bundle-name-row").hidden = false;
        update();
        return;
      }
      if (!confirmRow.hidden) {
        if (!confirmSkip.checked) throw new Error(t("请确认此配置包将在 P2P 模式下跳过服务端证书校验"));
        input.confirm_peer_skip = true;
      }
      const added = await post({...input,action:"import",name:$("bundle-name").value.trim()});
      if (run !== epoch || !dialog.open) return;
      dialog.close();
      if (quick) {
        const refreshed = await runVPNProfiles("load");
        if (run === epoch && refreshed) profileStatus(t("已导入 VPN 服务器") + " · " + added.name);
        return;
      }
      if (wizard !== vpnWizard) return;
      const data = await api("vpn-profiles");
      if (run !== epoch || wizard !== vpnWizard) return;
      renderWizardProfiles(data,added.id);
      if (wizard.selectedProfile?.options?.["vpn-peer-mode"]) showVPNWizardStep(vpnWizardFinishStep());
      vpnWizardResult(() => t("服务器已添加并选中，保存并应用后生效。"));
    } catch (e) {
      if (run === epoch && dialog.open) error.textContent = errorText(e);
      else if (run === epoch && wizard === vpnWizard) vpnWizardResult(() => errorText(e),true);
    } finally {
      busy = false;
      controls.forEach(el => el.disabled = !!download && exportInputs.includes(el));
    }
  };
  dialog.showModal();
}
acceptExampleOnTab($("bundle-server"), () => $("bundle-server").placeholder);
$("profile-import").addEventListener("click", () => openVPNBundle(null, null, true));
$("wizard-bundle-open").addEventListener("click", () => openVPNBundle());

function renderVPNAccountPage(view, page, editing = null) {
  const query = vpnAccountQuery.trim().toLowerCase();
  const matches = query ? view.accounts.filter(a => a.username.toLowerCase().includes(query)) : view.accounts;
  const count = matches.length, pages = Math.max(1, Math.ceil(count / vpnAccountsPerPage));
  $("vpn-account-query").value = vpnAccountQuery;
  $("vpn-account-list").hidden = !count;
  $("vpn-account-empty").hidden = !!count;
  localText($("vpn-account-empty"), () => t(query ? "没有匹配的 VPN 账号" : "暂无 VPN 账号"));
  vpnAccountPage = Math.max(1, Math.min(page, pages));
  const start = (vpnAccountPage - 1) * vpnAccountsPerPage;
  localText($("vpn-account-count"), () => t("账号总数") + " " + view.accounts.length +
    (query ? " · " + t("匹配") + " " + count : "") + " · " + t("每页 64 条"));
  $("vpn-account-page").textContent = vpnAccountPage + " / " + pages;
  $("vpn-account-prev").disabled = vpnAccountPage === 1;
  $("vpn-account-next").disabled = vpnAccountPage === pages;
  const list = $("vpn-account-list");
  list.replaceChildren();
  vpnAccountDirty = false;
  for (const [index, account] of matches.slice(start, start + vpnAccountsPerPage).entries()) {
    if (account !== editing) {
      const summary = document.createElement("div"), name = document.createElement("strong");
      const status = document.createElement("span"), relay = document.createElement("span");
      const edit = document.createElement("button");
      summary.className = "vpn-account-summary";
      name.textContent = account.username;
      status.className = account.disabled ? "muted" : "account-enabled";
      localText(status, () => t(account.disabled ? "已禁用" : "已启用"));
      localText(relay, () => t(account.no_relay ? "禁止中转" : "允许中转"));
      edit.type = "button";
      edit.className = "secondary";
      localText(edit, () => t("编辑"));
      localAttr(edit, "aria-label", () => t("编辑") + " " + account.username);
      edit.addEventListener("click", () => {
        if (canLeaveVPNAccountEdit()) renderVPNAccountPage(view, vpnAccountPage, account);
      });
      const actions = document.createElement("div");
      actions.className = "bundle-actions";
      const bundle = document.createElement("button");
      bundle.type = "button";
      bundle.className = "secondary";
      bundle.disabled = !!account.disabled || !!view.blocked;
      localText(bundle, () => t("导出客户端配置"));
      bundle.addEventListener("click", () => openVPNBundle(account, view));
      actions.append(edit, bundle);
      summary.append(name, status, relay, actions);
      list.append(summary);
      continue;
    }
    const row = document.createElement("form");
    row.className = "tunnel-account-row vpn-account-row";
    const field = (label, type, value) => {
      const wrapper = document.createElement("label"), title = document.createElement("span"), input = document.createElement("input");
      localText(title, () => t(label));input.type = type;
      if (type === "checkbox") {
        wrapper.className = "vpn-account-disabled";
        input.checked = value;
      } else {
        wrapper.className = "vpn-account-credential-field";
        input.value = value;
        input.maxLength = 128;
        input.autocomplete = "off";
      }
      wrapper.append(title,input);row.append(wrapper);
      return input;
    };
    const username = field("用户名","text",account.username);
    username.required = true;
    const passwordField = document.createElement("div"), passwordRow = document.createElement("div");
    const passwordLabel = document.createElement("label"), secret = document.createElement("input");
    const toggle = document.createElement("button");
    passwordField.className = "vpn-account-credential-field";
    passwordRow.className = "vpn-password-row";
    secret.id = "vpn-account-row-password-" + index;
    secret.type = "password";
    secret.maxLength = 1024;
    secret.autocomplete = "new-password";
    passwordLabel.htmlFor = secret.id;
    localText(passwordLabel, () => t("密码"));
    toggle.type = "button";
    toggle.className = "secondary";
    toggle.setAttribute("aria-controls", secret.id);
    localText(toggle, () => t("显示密码"));
    bindVPNPasswordToggle(secret, toggle);
    localAttr(secret, "placeholder", () => t("留空保留原密码"));
    passwordRow.append(secret, toggle);
    passwordField.append(passwordLabel, passwordRow);
    row.append(passwordField);
    const disabled = field("禁用","checkbox",account.disabled);
    const noRelay = field("禁止中转","checkbox",!!account.no_relay);
    row.addEventListener("input", () => { vpnAccountDirty = true; });
    const actions = document.createElement("div");
    actions.className = "tunnel-account-actions";
    const save = document.createElement("button"), remove = document.createElement("button");
    save.type = "submit";remove.type = "button";
    save.className = remove.className = "secondary";
    localText(save, () => t("保存"));localText(remove, () => t("删除"));
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "secondary";
    localText(cancel, () => t("取消编辑"));
    cancel.addEventListener("click", () => {
      if (!vpnAccountsBusy) renderVPNAccountPage(view, vpnAccountPage);
    });
    actions.append(save,cancel,remove);row.append(actions);list.append(row);
    username.focus();
    row.addEventListener("submit", (event) => {
      event.preventDefault();
      runVPNAccountAction("save", {action:"update",username:account.username,new_username:username.value,password:secret.value,disabled:disabled.checked,no_relay:noRelay.checked});
    });
    remove.addEventListener("click", () => {
      if (window.confirm(t("确认删除 VPN 账号？") + " " + account.username)) runVPNAccountAction("save", {action:"delete",username:account.username});
    });
  }
}

async function runVPNAccountAction(action, change) {
  if (vpnAccountsBusy || !state.authenticated || serviceRestarting || configSaving) return;
  if (action === "save" && (!vpnAccountsView || vpnAccountsView.blocked)) return;
  if (change && (configByteLength(change.password || "") > 1024 || configByteLength(change.new_username || change.username) > 128)) {
    notice(() => t("VPN 用户名或密码超过允许长度"), true);
    return;
  }
  if (action === "save" && state.role === "server" && change?.action === "create" &&
      Array.from(change.password || "").length < 6) {
    const password = $("vpn-account-password");
    setConfigError(password, t("密码至少需要 6 个字符"), $("vpn-account-password-error"));
    password.focus();
    return;
  }
  if (state.role === "server" && (action === "load" || change?.action === "create") && !canLeaveVPNAccountEdit()) return;
  const run = epoch, result = $("vpn-account-test-result");
  if (action === "load") $("vpn-account-test-panel").hidden = state.role !== "client";
  const buttons = ["vpn-accounts-refresh","vpn-account-save","vpn-account-test","vpn-account-query"].map($);
  vpnAccountsBusy = true;
  buttons.forEach(button => button.disabled = true);
  result.hidden = action !== "test";
  if (action === "test") {
    result.classList.toggle("bad",false);
    localText(result, () => t("正在测试 VPN 连接、认证和数据报回显…"));
  }
  try {
    const data = action === "test"
      ? await api("vpn-test", {method:"POST",body:JSON.stringify({fields:{}})})
      : await api("vpn-accounts", action === "save"
        ? {method:"PUT",body:JSON.stringify({...change,revision:vpnAccountsView.revision})}
        : {});
    if (run !== epoch || !state.authenticated) return;
    if (action === "test") {
      result.classList.toggle("bad",!data.ok);
      localText(result, () => vpnTestText(data));
      return;
    }
    if (change?.action === "create") {
      vpnAccountQuery = "";
      vpnAccountPage = Math.ceil(data.accounts.length / vpnAccountsPerPage);
    }
    renderVPNAccounts(data);
    updateVPNRestartPending(data);
    syncVPNAccountConfig(data);
    if (action === "save") {
      invalidateVPNProbe();
      notice(() => t(data.live_applied ? "VPN 账号变更已立即生效。"
        : state.role === "server" ? "VPN 账号已保存，下次启动 VPN 时生效。"
        : "VPN 账号已保存，重启 VPN 后生效"));
    }
  } catch (error) {
    if (run !== epoch || !state.authenticated) return;
    if (action === "test") {
      result.classList.toggle("bad",true);
      localText(result, () => t("VPN 测试失败") + " · " + errorText(error));
    } else notice(() => errorText(error),true);
  } finally {
    if (run === epoch) {
      vpnAccountsBusy = false;
      buttons.forEach(button => button.disabled = false);
    }
  }
}

function syncSavedVPNFields(fields, pending) {
  for (const entry of configInputs) {
    if (!Object.hasOwn(fields, entry.key)) continue;
    entry.original = fields[entry.key];
    if (!entry.dirty) {
      entry.input.value = entry.original;
      if (["vpn-mesh-enabled","vpn-host-services-enabled"].includes(entry.key)) entry.input.checked = /^(true|1|t)$/i.test(entry.original);
    }
    entry.dirty = entry.input.value !== entry.original;
    updateConfigSaveButton(entry, configSaving || serviceRestarting);
  }
  updateProxyMappingMode();
  invalidateVPNProbe();
  localText($("pending-label"), () => (Object.keys(configEdits()).length ? t("有未保存修改 · ") : "") +
    t(pending ? "已保存 · 待应用" : "配置文件已同步"));
}

function syncVPNAccountConfig(data) {
  if (!data.config_changed || data.previous_config_revision !== revision || !data.config_revision) return;
  revision = data.config_revision;
  const key = state.role === "server" ? "vpn-accounts-file" : "vpn-credentials-file";
  syncSavedVPNFields({[key]: data.config_value}, !data.live_applied);
}
function changeVPNAccountPage(delta) {
  if (!vpnAccountsView || state.role !== "server" || !canLeaveVPNAccountEdit()) return;
  renderVPNAccountPage(vpnAccountsView, vpnAccountPage + delta);
}
$("vpn-account-query").addEventListener("input", event => {
  if (event.isComposing) return;
  const input = $("vpn-account-query");
  if (!vpnAccountsView || state.role !== "server" || !canLeaveVPNAccountEdit()) {
    input.value = vpnAccountQuery;
    return;
  }
  vpnAccountQuery = input.value;
  renderVPNAccountPage(vpnAccountsView, 1);
});
$("vpn-account-prev").addEventListener("click", () => changeVPNAccountPage(-1));
$("vpn-account-next").addEventListener("click", () => changeVPNAccountPage(1));
$("vpn-accounts-refresh").addEventListener("click", () => runVPNAccountAction("load"));
bindVPNPasswordToggle($("vpn-account-password"), $("vpn-account-toggle-password"));
$("vpn-account-password").addEventListener("input", () => {
  const password = $("vpn-account-password");
  const message = state.role === "server" && password.value && Array.from(password.value).length < 6
    ? t("密码至少需要 6 个字符") : "";
  setConfigError(password, message, $("vpn-account-password-error"));
});
$("vpn-account-test").addEventListener("click", () => runVPNAccountAction("test"));
$("vpn-account-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const flags = state.role === "server" ? {disabled:$("vpn-account-disabled").checked, no_relay:$("vpn-account-no-relay").checked} : {};
  runVPNAccountAction("save", {...flags,action:state.role === "server" ? "create" : "save",
    username:$("vpn-account-name").value,password:$("vpn-account-password").value});
});

const vpnWizardLabels = {
  "vpn-mode": "运行模式",
  "vpn-server": "VPN 服务端地址",
  "vpn-network": "VPN 子网",
  "vpn-ip-whitelist": "IP 直连白名单",
  "vpn-peer-mode": "客户端互访路径",
  "vpn-peer-skip-verify": "跳过服务端证书校验（仅限测试）",
  "vpn-peer-interface": "P2P 物理网卡",
 "vpn-ice-policy":"ICE 策略","vpn-ice-servers-file":"STUN/TURN 配置文件",
 "vpn-turn-listen":"TURN UDP 监听","vpn-turn-tcp-listen":"TURN TCP 监听","vpn-turn-tls-listen":"TURN TLS 监听",
 "vpn-turn-public-ip":"TURN 中继 IP","vpn-turn-realm":"TURN 认证域","vpn-turn-accounts-file":"TURN 账号文件","vpn-turn-min-port":"TURN 最小中继端口","vpn-turn-max-port":"TURN 最大中继端口",
  "vpn-tls-skip-verify": "跳过主连接证书校验",
  "vpn-key-file": "共享密钥文件",
  "vpn-tls-ca": "自定义 CA 证书文件",
  "vpn-mtu": "VPN MTU",
  "vpn-dns": "VPN DNS",
  "vpn-dns-service": "macOS 网络服务",
};
const vpnServerWizardLabels = {
  "vpn-mode": "运行模式",
  "vpn-quic-listen": "QUIC 监听地址",
  "vpn-udp-listen": "纯 UDP 监听地址",
  "vpn-tcp-listen": "TCP / WSS 监听地址",
  "vpn-tls-cert": "VPN 服务端证书文件",
  "vpn-tls-key": "VPN 服务端证书私钥文件",
  "vpn-key-file": "共享密钥文件",
  "vpn-network": "VPN 子网",
  "vpn-mtu": "VPN MTU",
  "vpn-manage-network": "自动配置转发和 NAT",
  "vpn-egress-interface": "出口网卡",
};
const vpnServerMeshWizardLabels = {
  "vpn-mesh-enabled": "开启服务节点组网", "vpn-mesh-node-id": "组网节点 ID",
  "vpn-mesh-network": "本节点地址段", "vpn-mesh-ip": "本节点 VPN IP", "vpn-mesh-relay": "允许本节点中继",
  "vpn-mesh-listen": "组网 QUIC 监听", "vpn-mesh-udp-listen": "组网 UDP 监听", "vpn-mesh-tcp-listen": "组网 TCP / WSS 监听",
  "vpn-mesh-ca": "组网 CA 证书", "vpn-mesh-cert": "组网节点证书", "vpn-mesh-key": "组网节点私钥",
  "vpn-internet-egress": "客户端互联网出口",
};
const vpnServerP2PWizardLabels = {
  "vpn-allow-client-to-client": "允许客户端互访", "vpn-peer-listen": "P2P 地址发现监听",
  "vpn-peer-advertise": "P2P 公网通告地址（可选）",
  "vpn-turn-listen": "TURN UDP 监听", "vpn-turn-tcp-listen": "TURN TCP 监听", "vpn-turn-tls-listen": "TURN TLS 监听",
  "vpn-turn-public-ip": "TURN 中继 IP", "vpn-turn-realm": "TURN 认证域", "vpn-turn-accounts-file": "TURN 账号文件",
  "vpn-turn-min-port": "TURN 最小中继端口", "vpn-turn-max-port": "TURN 最大中继端口",
};
const clientPeerKeys = ["vpn-peer-mode", "vpn-peer-skip-verify", "vpn-peer-interface", "vpn-ice-policy", "vpn-ice-servers-file"];
function clientPeerEnabled() {
  return vpnWizard.fields.get("vpn-peer-mode")?.input.value === "auto";
}
function clientPeerSkipsVerification() {
  return clientPeerEnabled() && !!vpnWizard.fields.get("vpn-peer-skip-verify")?.input.checked;
}
function renderWizardICE(fields) {
  const policy = vpnWizard.fields.get("vpn-ice-policy");
  const file = vpnWizard.fields.get("vpn-ice-servers-file");
  if (!policy && !file) return;
  const panel = document.createElement("details"), heading = document.createElement("summary");
  const grid = document.createElement("div"), hint = document.createElement("p");
  grid.className = "vpn-wizard-optional-fields";
  hint.className = "muted";
  for (const field of [policy, file]) {
    if (!field) continue;
    grid.append(field.row);
    field.reveal = () => { panel.open = true; };
  }
  if (policy) localText(policy.help, () => t("通常选择自动。仅 TURN 需要可用的 TURN 服务，旧版打洞仅用于兼容旧客户端。"));
  if (file) {
    localAttr(file.input, "placeholder", () => t("留空自动获取，或填写本机 JSON 文件路径"));
    localText(file.help, () => t("使用第三方服务或固定 TURN 账号时，上传 JSON 文件或填写客户端上的路径。点击「说明」查看示例。"));
  }
  panel.append(heading, hint, grid);
  fields.append(panel);
  const refresh = () => {
    const strategy = policy?.input.value || "all", custom = !!file?.input.value.trim();
    panel.hidden = !clientPeerEnabled();
    if (custom || strategy !== "all") panel.open = true;
    renderICEGuidance(heading, hint, strategy, custom);
  };
  policy?.input.addEventListener("change", refresh);
  file?.input.addEventListener("input", refresh);
  return refresh;
}
function renderClientPeerStep() {
  const intro = document.createElement("p"), fields = document.createElement("div"), note = document.createElement("p");
  fields.className = "vpn-wizard-optional-fields";
  const locked = vpnWizard.fields.get("vpn-peer-mode")?.entry.overridden;
  localText(intro, () => t(locked ? "命令行已指定 P2P 模式，向导无法更改。" :
    "跳过此步骤将关闭 P2P，客户端互访通过 VPN 服务端中转。保存并应用后生效。"));
  $("vpn-wizard-p2p").replaceChildren(intro, fields, note);
  const address = vpnWizard.fields.get("vpn-server"), verification = vpnWizard.fields.get("vpn-tls-skip-verify");
  const ca = vpnWizard.fields.get("vpn-tls-ca"), caImport = vpnWizard.imports.get("ca");
  const mode = vpnWizard.fields.get("vpn-peer-mode");
  for (const key of clientPeerKeys) {
    const field = vpnWizard.fields.get(key);
    if (field && !key.startsWith("vpn-ice-")) fields.append(field.row);
  }
  const refreshICE = renderWizardICE(fields);
  const update = () => {
    refreshICE?.();
    const udp = address?.input.value.trim().toLowerCase().startsWith("udp://");
    const auto = clientPeerEnabled();

    const skip = clientPeerSkipsVerification();
    vpnWizard.requirePeerTLS = !udp && auto && !skip && verification?.input.checked;
    if (verification) {
      verification.row.hidden = !!udp;
      if (vpnWizard.selectedProfile) verification.input.disabled = true;
    }
    for (const key of clientPeerKeys.slice(1)) {
      const field = vpnWizard.fields.get(key);
      if (field) field.row.hidden = !auto;
    }
    note.hidden = !auto;
    note.classList.toggle("bad", skip);
    localText(note, () => skip ? t("服务端身份未验证。请勿在不可信网络中使用此设置。") : t(vpnWizard.requirePeerTLS
      ? "启用 P2P 将同时开启 VPN 服务端证书校验。系统已信任服务端证书时无需上传 CA。"
      : "P2P 使用经过证书校验的控制连接。系统已信任服务端证书时无需上传 CA。") + " " + t("如需配置信任，请返回第二步。"));
    if (!ca) return;
    ca.row.hidden = !!(!udp && verification?.input.checked && !auto);
    if (ca.pin) ca.pin.hidden = !!(udp || vpnWizard.selectedProfile || verification?.entry.overridden);
    localText(ca.help, () => t(udp
      ? (auto ? "UDP P2P 的独立控制连接默认校验证书；私有 CA 或自签名证书需要可信 CA，验证失败时继续通过 UDP 中转。" : "纯 UDP 使用共享密钥认证，无需 CA 证书。")
      : "QUIC、TCP 和 WSS 使用 TLS。系统已信任服务端证书时无需上传；使用自签名或私有 CA 时，须提供可信的 PEM 证书，可上传、填写现有路径或复用已配置的 tls-ca。"));
    if (caImport) {
      caImport.panel.hidden = ca.row.hidden || !!vpnWizard.selectedProfile;
      if (caImport.panel.hidden) caImport.file.value = "";
    }
  };
  const peerSkip = vpnWizard.fields.get("vpn-peer-skip-verify");
  if (peerSkip && !peerSkip.entry.overridden) address?.input.addEventListener("input", () => {
    peerSkip.input.checked = false;
  });
  for (const field of [address, verification, mode, peerSkip]) field?.input.addEventListener("input", update);
  mode?.input.addEventListener("change", update);
  vpnWizard.updatePeer = update;
  update();
}
function vpnWizardFieldStep(key) {
  if (!vpnWizard?.server) {
    if (["vpn-server", "vpn-network", "vpn-key-file", "vpn-credentials-file", "vpn-tls-ca", "vpn-tls-skip-verify"].includes(key)) return 1;
    return clientPeerKeys.includes(key) ? 2 : 0;
  }
  return key in vpnServerMeshWizardLabels ? 2 : key in vpnServerP2PWizardLabels ? 3 : 0;
}
function vpnWizardFinishStep() { return vpnWizard.server ? 4 : 3; }
function vpnWizardFieldActive(key, throughStep = Infinity) {
  const step = vpnWizardFieldStep(key);
  if (!vpnWizard.server && vpnWizard.selectedProfile && key === "vpn-key-file") return false;
  if (!vpnWizard.server) return step <= throughStep && (step !== 2 || key === "vpn-peer-mode" || clientPeerEnabled());
  return !step || (step <= throughStep && vpnWizard.optional[step].value === "configure");
}
function renderVPNWizardOptionalSteps() {
  vpnWizard.optional = {};
  for (const [step, id, title, help] of [
    [2, "mesh", "服务节点内网组网（可选）", "服务节点可通过虚拟内网 IP 互通，不改变服务器自身默认出网路由。配置本节点身份、独立地址段、VPN IP 及双向认证证书。成员表只配置身份和端点；远端地址通过签名通告自动学习，各节点地址段不可重叠。默认测试证书仅供本机使用，正式部署请替换。"],
    [3, "p2p", "P2P NAT 穿透（可选）", "允许客户端互访并配置独立 QUIC 地址发现监听。客户端需选择 vpn-peer-mode = auto。没有本地 ICE 服务配置时，可通过 P2P 控制连接获取临时 TURN 凭据。可选配置 TURN，在无法直连时提供中继；P2P 失败仍自动回退原 VPN 服务端中转。"],
  ]) {
    const panel = $("vpn-wizard-" + id); panel.replaceChildren();
    const heading = document.createElement("h4"), intro = document.createElement("p"), label = document.createElement("label"), choice = document.createElement("select"), note = document.createElement("p"), fields = document.createElement("div");
    localText(heading, () => t(title)); localText(intro, () => t(help));
    localText(label, () => t("本步骤操作"));
    choice.id = "vpn-wizard-" + id + "-choice"; label.htmlFor = choice.id;
    for (const [value, text] of [["skip", "跳过，保留已有配置"], ["configure", "配置此功能"]]) {
      const option = document.createElement("option"); option.value = value; localText(option, () => t(text)); choice.append(option);
    }
    choice.value = "skip";
    localText(note, () => t(step === 2 ? "本步骤配置本节点的组网基础参数，不会自动开启组网。完成向导后，请前往 VPN 参数 → 服务节点组网，按需配置“允许对端接入”或“主动连接”，再开启组网并应用。" : "跳过不会关闭或修改已配置功能；填写的参数仅在最后保存并应用时启用。上传或在线编辑会立即写入文件。")); note.className = "muted";
    fields.hidden = true; fields.className = "vpn-wizard-optional-fields";
    choice.addEventListener("change", () => {
      fields.hidden = choice.value !== "configure";
      if (choice.value === "configure") {
        const key = step === 2 ? "vpn-mesh-enabled" : "vpn-allow-client-to-client";
        const field = vpnWizard.fields.get(key);
        if (step === 3 && field && !field.entry.overridden) field.input.value = "true";
        const peer = vpnWizard.fields.get("vpn-peer-listen");
        if (step === 3 && peer && !peer.entry.overridden && !peer.input.value) peer.input.value = "0.0.0.0:8446";
      }
      $("vpn-wizard-result").hidden = true;
    });
    panel.append(heading, intro, label, choice, note, fields);
    if (step === 3) {
      fields.append(vpnICEHelpLink());
      const turn = document.createElement("details"), title = document.createElement("summary");
      localText(title, () => t("TURN 中继服务（可选）")); turn.append(title); fields.turn = turn;
    }
    vpnWizard.optional[step] = choice;
    vpnWizard.optional[step].fields = fields;
  }
}
const vpnServerWizardDefaults = {"vpn-udp-listen":"0.0.0.0:8445", "vpn-tcp-listen":"0.0.0.0:8444"};
const vpnServerWizardFiles = new Set(["vpn-tls-cert", "vpn-tls-key", "vpn-key-file", "vpn-mesh-ca", "vpn-mesh-cert", "vpn-mesh-key", "vpn-turn-accounts-file"]);
let vpnWizard = null;

function setVPNWizardPasswordVisible(visible) {
  setVPNPasswordVisible($("vpn-wizard-password"), $("vpn-wizard-toggle-password"), visible);
}

function showVPNWizardStep(step) {
  $("vpn-wizard").classList.toggle("vpn-wizard-mesh-step", !!vpnWizard?.server && step === 2);
  vpnWizard.step = step;
  setVPNWizardPasswordVisible(false);
  const finish = vpnWizardFinishStep(), done = finish + 1;
  const titles = vpnWizard.server
    ? ["监听参数", "VPN 账号（可选）", "服务节点内网组网（可选）", "P2P NAT 穿透（可选）", "保存与应用", "配置完成"]
    : ["连接参数", "VPN 服务器与账号", "P2P NAT 穿透（可选）", "测试与应用", "配置完成"];
  localText($("vpn-wizard-step"), () => Math.min(step + 1, done) + " / " + done + " · " + t(titles[step]));
  $("vpn-wizard-parameters").hidden = step !== 0;
  $("vpn-wizard-credentials").hidden = step !== 1;
  $("vpn-wizard-mesh").hidden = !vpnWizard.server || step !== 2;
  $("vpn-wizard-p2p").hidden = step !== (vpnWizard.server ? 3 : 2);
  $("vpn-wizard-finish").hidden = step !== finish;
  $("vpn-wizard-back").hidden = step === 0 || step === done;
  $("vpn-wizard-next").hidden = step >= finish;
  $("vpn-wizard-skip").hidden = vpnWizard.server ? ![1, 2, 3].includes(step) : step !== 2 || !!vpnWizard.fields.get("vpn-peer-mode")?.entry.overridden;
  $("vpn-wizard-test").hidden = $("vpn-wizard-apply-start").hidden = vpnWizard.server || step !== finish;
  $("vpn-wizard-apply").hidden = step !== finish;
  $("vpn-wizard-connection").hidden = !vpnWizard.watchConnection || step < finish;
  $("vpn-wizard-overview").hidden = step !== done;
  $("vpn-wizard-mesh-reminder").hidden = !vpnWizard.server || step !== done;
  $("vpn-wizard-mesh-settings").hidden = !vpnWizard.server || step !== done;
  $("vpn-wizard-result").hidden = true;
  const summary = $("vpn-wizard-optional-summary"); summary.replaceChildren(); summary.hidden = false;
  if (!vpnWizard.server) {
    const item = document.createElement("p");
    if (vpnWizard.selectedProfile) {
      const selected = vpnWizard.selectedProfile, server = document.createElement("p");
      server.textContent = [selected.name, selected.server, selected.network].join(" · ");
      summary.append(server);
    }
    localText(item, () => t(clientPeerEnabled() ? "P2P 已选择启用，直连失败时回退服务端中转。" : "P2P 已选择关闭，仅通过服务端中转。"));
    summary.append(item);
    if (clientPeerSkipsVerification()) {
      const warning = document.createElement("p");
      warning.className = "bad";
      localText(warning, () => t("服务端身份未验证。请勿在不可信网络中使用此设置。"));
      summary.append(warning);
    }
  }
  if (vpnWizard.server) for (const [stage, title] of [[2, "服务节点内网组网（可选）"], [3, "P2P NAT 穿透（可选）"]]) {
    const item = document.createElement("p");
    localText(item, () => t(title) + " · " + t(vpnWizard.optional[stage].value === "configure" ? "配置此功能" : "跳过，保留已有配置")); summary.append(item);
  }
  if (vpnWizard.turnToggle && vpnWizard.optional[3].value === "configure") {
    const item = document.createElement("p");
    localText(item, () => t("启用内置 TURN 中继服务") + " · " + t(vpnWizard.turnToggle.checked ? "已启用" : "已禁用"));
    summary.append(item);
  }
  updateVPNWizardNavigation();
  $("vpn-wizard-step").focus();
}

function vpnWizardResult(message, bad = false) {
  const result = $("vpn-wizard-result");
  localText(result, message);
  result.hidden = false;
  result.classList.toggle("bad", bad);
}

function vpnWizardErrorInputs(key) {
  const field = vpnWizard.fields.get(key);
  if (!field) return [];
  const imported = vpnWizard.imports.get(key === "vpn-key-file" ? "key" : key === "vpn-tls-ca" ? "ca" : "");
  return [field.input, ...(imported ? [imported.secret, imported.file, imported.method].filter(Boolean) : [])];
}

function clearVPNWizardFieldError(key) {
  const field = vpnWizard?.fields.get(key);
  if (!field) return;
  for (const input of vpnWizardErrorInputs(key)) setConfigError(input, "");
  setConfigError(field.input, "", field.error);
}

function showVPNWizardFieldErrors(error, fallbackKey) {
  const errors = {...(error.fieldErrors || {})};
  if (!Object.keys(errors).length && fallbackKey) errors[fallbackKey] = errorText(error);
  if (errors["vpn-accounts-file"] || errors["vpn-credentials-file"] || errors["vpn-require-account"]) {
    showVPNWizardStep(1);
    vpnWizard.errorFocus = $("vpn-wizard-user");
  }
  let first, firstKey;
  for (const [key, message] of Object.entries(errors)) {
    const field = vpnWizard.fields.get(key);
    if (!field) continue;
    field.reveal?.();
    for (const input of vpnWizardErrorInputs(key)) {
      setConfigError(input, t(message));
      if (!first && !input.hidden && input.type !== "hidden") { first = input; firstKey = key; }
    }
    setConfigError(field.input, t(message), field.error);
  }
  if (first) {
    const key = firstKey;
    const step = vpnWizardFieldStep(key);
    if (step && vpnWizard.server) {
      const choice = vpnWizard.optional[step];
      choice.value = "configure";
      choice.fields.hidden = false;
      if (key.startsWith("vpn-turn-")) {
        choice.fields.turn.hidden = false;
        choice.fields.turn.open = true;
      }
    }
    showVPNWizardStep(step);
    if (first.disabled) vpnWizard.errorFocus = first;
    else first.focus();
  }
}

function renderVPNWizardImport(kind, heading) {
  const panel = document.createElement("div");
  panel.className = "vpn-wizard-import";
  const file = document.createElement("input");
  file.type = "file";
  localAttr(file, "aria-label", () => t(kind === "key" ? "选择共享密钥文件" : "选择 CA 证书文件"));
  const button = document.createElement("button");
  button.type = "button";
  localText(button, () => t(kind === "key" ? "导入共享密钥" : "上传 CA 证书"));
  button.className = "secondary";
  panel.append(file);
  let secret, method;
  if (kind === "key") {
    secret = document.createElement("input");
    secret.type = "password";
    secret.autocomplete = "new-password";
    secret.maxLength = 64;
    localAttr(secret, "aria-label", () => t("新的共享密钥"));
    localAttr(secret, "placeholder", () => t("输入 64 个十六进制字符"));
    method = document.createElement("select");
    localAttr(method, "aria-label", () => t("共享密钥导入方式"));
    for (const [value, title] of [["manual", "手工输入共享密钥"], ["file", "导入共享密钥文件"]]) {
      const option = document.createElement("option");
      option.value = value;
      localText(option, () => t(title));
      method.append(option);
    }
    const updateMethod = () => {
      clearVPNWizardFieldError("vpn-key-file");
      const manual = method.value === "manual";
      file.hidden = manual;
      secret.hidden = !manual;
      if (manual) file.value = "";
      else secret.value = "";
    };
    method.value = "manual";
    method.addEventListener("change", updateMethod);
    heading.append(method);
    panel.replaceChildren(secret, file);
    updateMethod();
  }
  panel.append(button);
  if (kind === "key" && vpnWizard.server) {
    button.disabled = true;
    vpnWizard.fields.get("vpn-key-file").upload = button;
  }
  vpnWizard.imports.set(kind, {file, secret, method, panel});
  button.addEventListener("click", () => runVPNWizard(kind));
  return panel;
}

function renderVPNTestCertificate(wizard) {
  const panel = document.createElement("details"), summary = document.createElement("summary");
  panel.className = "vpn-test-certificate";
  localText(summary, () => t("生成 VPN 测试证书"));
  const note = document.createElement("small"), controls = document.createElement("div");
  localText(note, () => t("仅供测试。生成后立即写入新文件并填入上方两项，不覆盖原文件。保存并应用后生效，客户端可导入新的配置包信任此证书。"));
  function field(title, type) {
    const label = document.createElement("label"), caption = document.createElement("span");
    localText(caption, () => t(title));
    const input = document.createElement("input");
    input.type = type;
    label.append(caption, input);
    controls.append(label);
    return input;
  }
  const host = field("外网 IP 或域名", "text");
  host.placeholder = "vpn.example.com";
  host.autocomplete = "off";
  host.spellcheck = false;
  const expires = field("过期时间（本地时间）", "datetime-local");
  const date = new Date();
  date.setDate(date.getDate() + 30);
  expires.value = new Date(date.getTime() - date.getTimezoneOffset()*60000).toISOString().slice(0,16);
  const button = document.createElement("button");
  button.type = "button";
  button.className = "secondary";
  localText(button, () => t("生成并填入"));
  button.addEventListener("click", () => runVPNWizard("generate-tls"));
  controls.append(button);
  panel.append(summary, note, controls);
  wizard.testCertificate = {panel, host, expires, button};
  return panel;
}

function renderVPNServerFileControl(key, input) {
  const controls = document.createElement("div");
  controls.className = "vpn-wizard-server-file";
  const file = document.createElement("input");
  file.type = "file";
  file.hidden = true;
  const upload = document.createElement("button");
  upload.type = "button";
  upload.className = "secondary";
  upload.disabled = true;
  localText(upload, () => t(vpnWizard?.serverFiles[key]?.revision ? "上传覆盖" : "上传文件"));
  localAttr(upload, "aria-label", () => t(vpnWizard?.serverFiles[key]?.revision ? "上传覆盖" : "上传文件") + " · " + t(vpnWizard.labels[key]));
  upload.addEventListener("click", () => file.click());
  file.addEventListener("change", () => {
    const selected = file.files[0];
    file.value = "";
    if (selected) return runVPNWizard("server-file", {key, selected});
  });
  input.addEventListener("input", () => {
    const saved = vpnWizard.serverFiles[key];
    upload.disabled = !saved || (saved.revision ? input.value !== saved.path : input.disabled);
  });
  vpnWizard.fields.get(key).upload = upload;
  controls.append(input, upload, file);
  if (key === "vpn-mesh-cert") controls.append(meshIdentityButton(() => vpnWizard?.fields, true));
  if (["vpn-mesh-members-file", "vpn-mesh-access-file", "vpn-turn-accounts-file"].includes(key)) {
    const manage = document.createElement("button"); manage.type = "button"; manage.className = "secondary";
    localText(manage, () => t("在线创建 / 编辑"));
    manage.addEventListener("click", () => {
      const wizard = vpnWizard, field = wizard.fields.get(key), entry = field.entry;
      if (input.value !== (field.displayedPath ?? entry.original) && input.value !== entry.managedFile?.path) {
        vpnWizardResult(() => t("请先保存文件路径，再打开在线编辑。"), true); return;
      }
      return openVPNManagedFile(entry, result => {
        if (wizard !== vpnWizard) return;
        field.input.value = result.path;
        wizard.serverFiles[key] = result;
      }, () => Object.fromEntries(["vpn-mesh-ca", "vpn-mesh-cert", "vpn-mesh-key"].flatMap(key => {
        const field = wizard.fields.get(key); return field ? [[key, field.input.value]] : [];
      })));
    });
    controls.append(manage);
  }
  return controls;
}

function updateVPNWizardNavigation() {
  if (!vpnWizard) return;
  const loading = vpnWizard.server && vpnWizard.serverFilesState === "loading";
  const notReady = vpnWizard.server ? vpnWizard.serverFilesState !== "ready" : vpnWizard.step === 1 && vpnWizard.addingProfile;
  const busy = vpnWizard.busy || configSaving || serviceRestarting;
  $("vpn-wizard-next").disabled = !!(busy || notReady);
  $("vpn-wizard-next").setAttribute("aria-busy", String(loading));
  localText($("vpn-wizard-next"), () => t(loading ? "正在加载…" : "下一步"));
  if (vpnWizard.testCertificate) vpnWizard.testCertificate.button.disabled = !!(busy || notReady);
  if (vpnWizard.filesNotice) vpnWizard.filesNotice.retry.disabled = !!(busy || loading);
}

async function loadVPNServerFiles(wizard) {
  if (wizard !== vpnWizard || wizard.serverFilesState === "loading" || wizard.busy) return;
  const {panel, message, retry} = wizard.filesNotice;
  wizard.serverFilesState = "loading";
  panel.hidden = false; retry.hidden = true; panel.classList.toggle("bad", false);
  localText(message, () => t("正在读取服务端证书及文件路径，请稍候…"));
  updateVPNWizardNavigation();
  try {
    const files = await api("vpn-server-files");
    if (wizard !== vpnWizard) return;
    wizard.serverFiles = files;
    for (const [key, file] of Object.entries(files)) {
      const field = wizard.fields.get(key);
      if (!field?.upload || field.input.value !== (field.initialPath ?? field.entry.original)) continue;
      field.input.value = field.displayedPath = file.path;
      field.upload.disabled = !file.revision && (key === "vpn-key-file" || field.entry.overridden);
      if (key !== "vpn-key-file") {
        localText(field.upload, () => t(file.revision ? "上传覆盖" : "上传文件"));
      }
    }
    if (wizard.testCertificate) {
      wizard.testCertificate.panel.open = !files["vpn-tls-cert"]?.path || !files["vpn-tls-key"]?.path;
    }
    wizard.serverFilesState = "ready"; panel.hidden = true;
  } catch (error) {
    if (wizard !== vpnWizard) return;
    wizard.serverFilesState = "error"; retry.hidden = false; panel.classList.toggle("bad", true);
    localText(message, () => t("证书及文件路径读取失败，请重试加载后继续。") + " · " + errorText(error));
  } finally {
    if (wizard === vpnWizard) updateVPNWizardNavigation();
  }
}

function renderVPNWizardAddressControl(input) {
  const controls = document.createElement("div");
  controls.className = "vpn-wizard-address-control";
  const button = document.createElement("button");
  button.type = "button";
  button.className = "secondary";
  localText(button, () => t("测试"));
  localAttr(button, "aria-label", () => t("测试 VPN 连接"));
  const result = document.createElement("small");
  result.id = "vpn-wizard-address-result";
  result.className = "vpn-wizard-address-result";
  result.hidden = true;
  result.setAttribute("role", "status");
  result.setAttribute("aria-live", "polite");
  vpnWizard.addressTest = {button, result};
  button.addEventListener("click", () => runVPNWizard("address-test"));
  controls.append(input, button);
  updateVPNWizardAddressTest();
  return controls;
}

function updateVPNWizardAddressTest() {
  const test = vpnWizard?.addressTest;
  if (!test) return;
  test.button.disabled = vpnWizard.busy || configSaving || serviceRestarting ||
    !vpnWizard.fields.get("vpn-server")?.input.value.trim();
  localText(test.button, () => t(vpnWizard.testingAddress ? "测试中…" : "测试"));
}

function vpnWizardAddressResult(message, bad = false) {
  const result = vpnWizard?.addressTest?.result;
  if (!result) return;
  localText(result, message);
  result.hidden = false;
  result.classList.toggle("bad", bad);
}

function renderWizardProfiles(data, selectedID = "") {
  profileP2P = !!data.p2p_enabled;
  updateProfileTLS();
  const wizard = vpnWizard, select = $("wizard-profile");
  if (selectedID && !data.items.some(item => item.id === selectedID && !item.active)) {
    throw new Error(t("配置已变化，请重新打开向导。"));
  }
  wizard.profiles = data;
  select.replaceChildren();
  const option = (id, label) => {
    const node = document.createElement("option");
    node.value = id;
    localText(node, label);
    select.append(node);
  };
  const active = data.items.find(p => p.active);
  option("", () => active ? t("当前配置") + " · " + active.name : t("手动配置"));
  for (const item of data.items) {
    if (!item.active) option(item.id, () => item.name + " · " + item.server);
  }
  option("new", () => t("添加 VPN 服务器"));
  $("wizard-profile-picker").hidden = false;
  select.value = selectedID;
  chooseWizardProfile();
}

function chooseWizardProfile() {
  const wizard = vpnWizard, id = $("wizard-profile").value;
  const selected = wizard.profiles.items.find(item => item.id === id && !item.active);
  const adding = id === "new";
  const address = wizard.fields.get("vpn-server"), network = wizard.fields.get("vpn-network");
  if (!wizard.selectedProfile && !wizard.addingProfile) {
    wizard.manualServer = {options:Object.fromEntries(["vpn-peer-mode","vpn-ice-policy","vpn-ice-servers-file","vpn-mtu","vpn-dns","vpn-ip-whitelist"]
      .map(key => [key,wizard.fields.get(key)?.input.value])),server:address.input.value, network:network?.input.value,
      peer_skip_verify:wizard.fields.get("vpn-peer-skip-verify")?.input.checked,
      ca:wizard.fields.get("vpn-tls-ca")?.input.value, skip_verify:wizard.fields.get("vpn-tls-skip-verify")?.input.checked};
  }
  wizard.selectedProfile = selected;
  wizard.addingProfile = adding;
  const source = selected || wizard.manualServer;
  for (const [key,value] of Object.entries(wizard.manualServer.options)) {
    const field = wizard.fields.get(key);
    if (field && !field.entry.overridden) field.input.value = source.options?.[key] ?? value;
  }
  const peerSkip = wizard.fields.get("vpn-peer-skip-verify");
  if (peerSkip && !peerSkip.entry.overridden) peerSkip.input.checked = !!source.peer_skip_verify;
  const ca = wizard.fields.get("vpn-tls-ca"), skip = wizard.fields.get("vpn-tls-skip-verify");
  if (ca) {
    ca.input.value = source.ca || "";
    ca.input.readOnly = !!selected;
  }
  if (skip) {
    skip.input.checked = !!source.skip_verify;
    skip.input.disabled = !!selected || !!skip.entry.overridden;
  }
  address.input.value = source.server;
  address.input.readOnly = !!selected;
  if (network) {
    network.input.value = source.network;
    network.input.readOnly = !!selected;
  }
  const key = wizard.fields.get("vpn-key-file");
  if (key) key.row.hidden = !!selected;
  $("vpn-wizard-server-fields").hidden = adding;
  $("vpn-wizard-account-form").hidden = adding || !!selected || !wizard.account || !!wizard.account.blocked;
  $("vpn-wizard-account-status").hidden = adding || !!selected;
  $("wizard-profile-details").hidden = !selected;
  if (selected) {
    localText($("wizard-profile-details"), () => t("已引用保存的共享密钥") + " · " +
      (selected.account ? t("VPN 账号") + " " + (selected.username || t("已保存")) : t("仅共享密钥")));
  }
  $("wizard-profile-create").hidden = !adding;
  if (adding) {
    $("wizard-profile-create").append($("profile-form"));
    if (!$("profile-network").value) $("profile-network").value = wizard.profiles.network;
  }
  setVPNWizardPasswordVisible(false);
  wizard.updatePeer();
  if (wizard.addressTest) wizard.addressTest.result.hidden = true;
  $("vpn-wizard-result").hidden = true;
  for (const k of ["vpn-server","vpn-network","vpn-key-file","vpn-tls-ca","vpn-tls-skip-verify"]) clearVPNWizardFieldError(k);
  updateVPNWizardAddressTest();
  updateVPNWizardNavigation();
}

$("wizard-profile").addEventListener("change", chooseWizardProfile);
$("wizard-profile-add").addEventListener("click", () => {
  $("wizard-profile").value = "new";
  chooseWizardProfile();
  $("profile-name").focus();
});

function wizardProfilePayload(payload) {
  if (!vpnWizard.selectedProfile) return payload;
  // Bind the endpoint and both credentials to one server-side record.
  for (const key of ["vpn-server","vpn-network","vpn-key-file","vpn-credentials-file","vpn-require-account","vpn-tls-ca","vpn-tls-skip-verify"]) delete payload.fields[key];
  const peerSkip = vpnWizard.fields.get("vpn-peer-skip-verify");
  if (peerSkip && !peerSkip.entry.overridden && clientPeerEnabled() && payload.fields["vpn-peer-mode"] !== "relay") {
    payload.fields["vpn-peer-skip-verify"] = String(peerSkip.input.checked);
  }
  payload.profile = {id:vpnWizard.selectedProfile.id, revision:vpnWizard.profiles.revision};
  return payload;
}


function openVPNWizard() {
  if (vpnWizard?.busy) return;
  const container = $("vpn-wizard-fields");
  container.replaceChildren();

  const connection = document.createElement("div");
  connection.className = "vpn-wizard-connection-fields";
  const server = state.role === "server";
  $("wizard-profile-picker").hidden = $("wizard-profile-create").hidden = $("wizard-profile-details").hidden = true;
  $("vpn-wizard-account-status").hidden = false;
  const serverFields = $("vpn-wizard-server-fields");
  serverFields.replaceChildren();
  serverFields.hidden = server;
  if (!server) container.append(connection);
  const labels = server ? {...vpnServerWizardLabels, ...vpnServerMeshWizardLabels, ...vpnServerP2PWizardLabels} : vpnWizardLabels;
  vpnWizard = {revision, server, labels, fields: new Map(), imports: new Map(), serverFiles: {}, serverFilesState:server ? "pending" : "ready", account: null, busy: false};
  if (server) {
    renderVPNWizardOptionalSteps();
    const wizard = vpnWizard, panel = document.createElement("div"), message = document.createElement("p"), retry = document.createElement("button");
    panel.className = "vpn-wizard-file-status"; panel.id = "vpn-wizard-file-status"; panel.hidden = true;
    message.id = "vpn-wizard-file-message"; message.setAttribute("role", "status"); message.setAttribute("aria-live", "polite");
    retry.id = "vpn-wizard-file-retry"; retry.type = "button"; retry.className = "secondary"; retry.hidden = true;
    localText(retry, () => t("重试加载"));
    retry.addEventListener("click", () => { if (wizard.serverFilesState === "error" && !configSaving && !serviceRestarting) return loadVPNServerFiles(wizard); });
    panel.append(message, retry); container.append(panel); wizard.filesNotice = {panel, message, retry};
    $("vpn-wizard-next").setAttribute("aria-describedby", message.id);
  } else $("vpn-wizard-next").setAttribute("aria-describedby", "");
  localText($("vpn-wizard-intro"), () => t(server ? "配置服务端 VPN 的监听、认证和虚拟网络，可选配置服务节点组网及 P2P NAT 穿透。" : "按服务端提供的信息配置客户端 VPN。"));
  localText($("vpn-wizard-parameters-help"), () => t(server
    ? "至少配置一个监听地址。QUIC、TCP 和 WSS 需要证书和私钥，可复用现有 TLS 配置。上传会立即覆盖当前文件，包括代理共用的文件。证书与私钥必须配对后再应用。"
    : "先设置运行模式和通用网络参数，下一步填写 VPN 服务器地址、子网、共享密钥和账号。"));
  localText($("vpn-wizard-credentials-help"), () => t(server
    ? "可直接跳过，稍后在“VPN 账号”中配置。跳过仅清除本步未保存的输入，不修改已有账号或认证要求；新增账号会立即保存。"
    : "选择已有服务器可复用密钥和账号。新增服务器会立即保存到列表，完成向导并应用后才切换连接。手动导入密钥或保存凭据会立即写入文件。"));
  localText($("vpn-wizard-finish-help"), () => t(server
    ? "应用后服务端会自动监听。应用时会一并应用磁盘上待生效的配置，可能中断现有连接。"
    : "测试使用向导中的参数和已保存的凭据。应用时会一并应用磁盘上待生效的配置，可能中断现有连接。"));
  localText($("vpn-wizard-account-save"), () => t(server ? "新增 VPN 账号" : "保存 VPN 凭据"));
  $("vpn-wizard-apply").className = server ? "primary" : "secondary";
  $("vpn-wizard-user").value = $("vpn-wizard-password").value = "";
  $("vpn-wizard-account-form").hidden = true;
  for (const [key, title] of Object.entries(labels)) {
    if (key === "vpn-dns-service" && vpnConfigSupport?.os !== "darwin") continue;
    const entry = configInputs.find(item => item.key === key);
    if (!entry) continue;
    const row = document.createElement("div");
    const keyImport = key === "vpn-key-file";
    const label = document.createElement(keyImport ? "div" : "label");
    const name = document.createElement("strong");
    const help = document.createElement("small");
    const checkbox = key === "vpn-tls-skip-verify" || key === "vpn-peer-skip-verify";
    const fileField = keyImport || key === "vpn-tls-ca";
    const input = document.createElement(entry.rule.choices && !checkbox ? "select" : "input");
    localText(name, () => t(title) + (entry.overridden ? " · " + t("命令行优先") : ""));
    name.append(configParameterHelpLink(parameterHelpFields.get(key) || {key}));
    localText(help, () => configDescription(entry, state.role));
    help.id = "vpn-wizard-help-" + key;
    input.setAttribute("aria-describedby", help.id);
    if (checkbox) {
      input.type = "checkbox";
      input.checked = /^(true|1|t)$/i.test(entry.original);
      label.className = "vpn-wizard-checkbox";
      row.className = "vpn-wizard-verification";
    } else if (entry.rule.choices) {
      if (key === "vpn-mode" && !entry.overridden) {
        const prompt = document.createElement("option");
        prompt.value = "disabled";
        prompt.disabled = true;
        localText(prompt, () => t("请选择启用 VPN 的运行模式。"));
        input.append(prompt);
      }
      for (const value of entry.rule.choices) {
        if (key === "vpn-mode" && value === "disabled" && !entry.overridden) continue;
        const option = document.createElement("option");
        option.value = value;
        localText(option, () => t(key === "vpn-peer-mode"
          ? (value === "auto" ? "启用 P2P，优先直连" : "关闭 P2P，仅通过服务端中转")
          : key === "vpn-ice-policy" ? ({all:"自动（推荐）", relay:"仅 TURN 中继", legacy:"旧版打洞"})[value] || value
          : ({disabled: "关闭", both: "代理与 VPN 共存", only: "仅 VPN"})[value] || value));
        input.append(option);
      }
    } else {
      input.autocomplete = "off";
      input.spellcheck = false;
    }
    input.value = key === "vpn-mode" && entry.overridden ? appliedVPNMode : entry.original;
    const example = parameterHelpFields.get(key)?.example;
    if (server && vpnWizardFieldStep(key) && example) {
      input.setAttribute("placeholder", example);
      acceptExampleOnTab(input, example, () => !entry.secret && !entry.rule.choices && key !== "vpn-turn-accounts-file" && key !== "vpn-turn-public-ip");
    }
    if (key === "vpn-ip-whitelist") {
      localAttr(input, "placeholder", () => t("例如：192.0.2.10,198.51.100.0/24,203.0.113.10-203.0.113.20"));
    }
    if (server && !entry.overridden && !input.value && vpnServerWizardDefaults[key]) {
      input.value = vpnServerWizardDefaults[key];
    }
    input.disabled = entry.overridden;
    if (keyImport) {
      label.className = "vpn-wizard-key-heading";
      input.type = "hidden";
      input.hidden = true;
    }
    input.addEventListener("input", () => {
      $("vpn-wizard-result").hidden = true;
      if (vpnWizard.addressTest) vpnWizard.addressTest.result.hidden = true;
      updateVPNWizardAddressTest();
    });
    vpnWizard.fields.set(key, {input, entry, row, help});
    if (!server && key === "vpn-server") {
      input.id = "vpn-wizard-input-vpn-server";
      const titleLabel = document.createElement("label");
      titleLabel.htmlFor = input.id;
      titleLabel.append(name);
      row.className = "vpn-wizard-address-field";
      const controls = renderVPNWizardAddressControl(input);
      const testHelp = document.createElement("small");
      localText(testHelp, () => t("测试当前向导参数和已保存的凭据；不会保存配置或启动 VPN。"));
      row.append(titleLabel, controls, help, testHelp, vpnWizard.addressTest.result);
    } else if (!server && key === "vpn-ice-servers-file" && !entry.overridden) {
      const titleLabel = document.createElement("label"), controls = document.createElement("div");
      titleLabel.htmlFor = input.id = "vpn-wizard-input-vpn-ice-servers-file";
      titleLabel.append(name);
      controls.className = "vpn-wizard-server-file";
      const picker = document.createElement("input"), upload = document.createElement("button");
      picker.type = "file"; picker.accept = ".json,application/json"; picker.hidden = true;
      upload.type = "button"; upload.className = "secondary";
      localText(upload, () => t("上传文件"));
      localAttr(upload, "aria-label", () => t("上传文件") + " · " + t(title));
      upload.addEventListener("click", () => picker.click());
      picker.addEventListener("change", () => {
        const selected = picker.files[0];
        picker.value = "";
        if (selected) return runVPNWizard("ice", {selected});
      });
      controls.append(input, upload, picker);
      row.className = "vpn-wizard-server-file-field";
      row.append(titleLabel, controls, help);
    } else if (server && vpnServerWizardFiles.has(key) && !keyImport) {
      const id = "vpn-wizard-input-" + key;
      input.id = id;
      const titleLabel = document.createElement("label");
      titleLabel.htmlFor = id;
      titleLabel.append(name);
      row.className = "vpn-wizard-server-file-field";
      // Display primary certificate paths only after the server checks them.
      if (["vpn-tls-cert", "vpn-tls-key"].includes(key)) {
        input.value = "";
        vpnWizard.fields.get(key).initialPath = "";
      }
      row.append(titleLabel, renderVPNServerFileControl(key, input), help);
    } else {
      label.append(name, input, help);
      row.append(label);
    }
    if (!server && vpnWizardFieldStep(key) === 1) {
      serverFields.append(row);
    } else if (!server && key === "vpn-mode") {
      connection.append(row);
    } else if (server && vpnWizardFieldStep(key)) {
      const fields = vpnWizard.optional[vpnWizardFieldStep(key)].fields;
      (key.startsWith("vpn-turn-") ? fields.turn : fields).append(row);
    } else if (server || !clientPeerKeys.includes(key)) {
      container.append(row);
    }
    if (server && key === "vpn-tls-key" && !entry.overridden && vpnWizard.fields.has("vpn-tls-cert") &&
        !vpnWizard.fields.get("vpn-tls-cert").entry.overridden) {
      container.append(renderVPNTestCertificate(vpnWizard));
    }
    if (key === "vpn-server") {
      const examples = document.createElement("details");
      examples.className = "vpn-wizard-examples";
      const summary = document.createElement("summary");
      const title = document.createElement("span");
      localText(title, () => t("地址示例") + " · QUIC / UDP / TCP / WSS");
      const arrow = document.createElement("span");
      arrow.className = "vpn-wizard-examples-arrow";
      arrow.setAttribute("aria-hidden", "true");
      arrow.textContent = "»";
      summary.append(title, arrow);
      examples.append(summary);
      for (const address of ["quic://vpn.example.com:8444/vpn", "udp://vpn.example.com:8445/vpn",
        "tcp://vpn.example.com:8444/vpn", "wss://vpn.example.com:443/vpn"]) {
        const sample = document.createElement("code");
        sample.className = "vpn-wizard-example";
        sample.textContent = address;
        examples.append(sample);
      }
      row.append(examples);
    }
    if (fileField) {
      row.className = server ? "vpn-wizard-server-key" : "vpn-wizard-file-field";
    }
    if (key === "vpn-key-file") {
      localText(help, () => t("共享密钥须与服务端一致。") + " " + configDescription(entry, state.role));
      if (keyImport && (server || !entry.overridden)) row.append(renderVPNWizardImport("key", label));
    }
    if (key === "vpn-tls-ca" && !entry.overridden) {
      row.append(renderVPNWizardImport("ca"));
      const pin = document.createElement("button");
      pin.type = "button";
      pin.className = "secondary";
      localText(pin, () => t("获取并核对证书指纹"));
      pin.addEventListener("click", () => runVPNWizard("pin"));
      vpnWizard.fields.get(key).pin = pin;
      vpnWizard.fields.get("vpn-tls-skip-verify")?.row.append(pin);
    }
    if (fileField) row.append(help);
    if (key === "vpn-ice-policy") row.append(vpnICEHelpLink());
    if (key === "vpn-peer-mode") localText(help, () => t("通常无需配置 STUN / TURN，直接点击下一步即可。直连失败时，允许中转的客户端可通过 VPN 服务端互访。"));
    const error = document.createElement("small");
    error.className = "config-error";
    error.id = "vpn-wizard-error-" + key;
    error.hidden = true;
    error.setAttribute("aria-live", "polite");
    row.append(error);
    vpnWizard.fields.get(key).error = error;
    for (const control of vpnWizardErrorInputs(key)) {
      control.setAttribute("aria-describedby", help.id + " " + error.id);
      control.addEventListener("input", () => clearVPNWizardFieldError(key));
    }
  }
  if (!server) renderClientPeerStep();
  if(server)vpnWizard.addressPlanner = renderMeshAddressPlanner(vpnWizard.optional[2].fields,vpnWizard.fields,true);
  if (server) vpnWizard.turnToggle = renderTurnSwitch(vpnWizard.fields, vpnWizard.optional[3].fields);
  showVPNWizardStep(0);
  renderVPNWizardConnection(vpnControlHealth);
  if (!vpnWizard.fields.has(server ? "vpn-quic-listen" : "vpn-server")) {
    vpnWizardResult(() => t("请先在配置页重新加载配置。"), true);
  }
  if (server) return loadVPNServerFiles(vpnWizard);
}

async function importVPNWizardFile(kind) {
  const run = epoch;
  const {file, secret} = vpnWizard.imports.get(kind);
  const selected = file.hidden ? null : file.files[0];
  let content = secret && !secret.hidden ? secret.value.trim() : "";
  if (!selected && !content) throw new Error(t(kind === "key" ? "请选择密钥文件或输入共享密钥。" : "请选择 CA 证书文件。"));
  if (selected) {
    if (selected.size > (kind === "key" ? 1024 : 256 * 1024)) throw new Error(t("文件过大"));
    content = (await selected.text()).trim();
  }
  if (run !== epoch) return;
  if (kind === "key" && !/^[0-9a-f]{64}$/i.test(content)) {
    throw new Error(t("共享密钥必须是 64 个十六进制字符"));
  }
  if (vpnWizard.server) {
    const current = vpnWizard.serverFiles["vpn-key-file"];
    if (!current?.revision) throw new Error(t("VPN 文件或路径已变化，或文件不可覆盖，请重新打开向导"));
    return api("vpn-server-files", {method:"PUT",
      body:JSON.stringify({field:"vpn-key-file", revision:current.revision, content})});
  }
  return api("vpn-client-file", {method:"POST", body:JSON.stringify({kind, content})});
}

function vpnWizardEdits(throughStep = Infinity) {
  const mode = vpnWizard.fields.get("vpn-mode")?.input.value;
  if (!vpnWizard.fields.has(vpnWizard.server ? "vpn-quic-listen" : "vpn-server")) throw new Error(t("请先在配置页重新加载配置。"));
  for (const key of vpnWizard.fields.keys()) clearVPNWizardFieldError(key);
  const fields = {}, values = {}, errors = {};
  for (const [key, {input}] of vpnWizard.fields) {
    if (!vpnWizardFieldActive(key, throughStep)) continue;
    values[key] = input.type === "checkbox" ? String(input.checked) : input.value;
  }
  if (!vpnWizard.server && throughStep >= 2 && vpnWizard.requirePeerTLS) {
    if (vpnWizard.fields.get("vpn-tls-skip-verify").entry.overridden) {
      errors["vpn-peer-mode"] = t("命令行禁止证书校验，无法启用 P2P。");
    } else values["vpn-tls-skip-verify"] = "false";
  }
  for (const [key, {input, entry, displayedPath}] of vpnWizard.fields) {
    if (entry.overridden || !vpnWizardFieldActive(key, throughStep)) continue;
    const value = values[key];
    const error = configValueError(key, value, entry.rule, values);
    if (error) errors[key] = error;
    if (!vpnWizard.server && key === "vpn-network") {
      const prefix = meshPrefix(value);
      if (!prefix || prefix.bits < 16 || prefix.bits > 30) errors[key] = t("请填写规范的 IPv4 VPN 子网（/16 至 /30）");
    }
    const original = input.type === "checkbox" ? String(/^(true|1|t)$/i.test(entry.original)) : entry.original;
    if (value !== original && value !== displayedPath) fields[key] = value;
  }
  if (!["both", "only"].includes(mode)) errors["vpn-mode"] = t("请选择启用 VPN 的运行模式。");
  const listeners = ["vpn-quic-listen", "vpn-udp-listen", "vpn-tcp-listen"];
  if (vpnWizard.server && !listeners.some(key =>
    vpnWizard.fields.get(key)?.entry.overridden || values[key])) {
    for (const key of listeners) if (vpnWizard.fields.has(key)) errors[key] = t("至少配置一个 VPN 监听地址。");
  }
  if (vpnWizard.turnToggle?.checked && !vpnWizard.turnToggle.lockedByCLI && vpnWizardFieldActive("vpn-turn-listen", throughStep) &&
      !turnListeners.some(key => values[key]?.trim())) {
    errors["vpn-turn-listen"] = t("启用 TURN 至少需要一个监听地址。");
  }
  for (const [key, error] of configRelationErrors(values)) errors[key] ||= error;
  const first = Object.entries(errors)[0];
  if (first) {
    const error = new Error(t(vpnWizard.labels[first[0]] || first[0]) + " · " + first[1]);
    error.fieldErrors = errors;
    throw error;
  }
  return fields;
}

function renderVPNWizardAccount(view, keepDraft = false) {
  vpnWizard.account = view;
  const user = $("vpn-wizard-user"), password = $("vpn-wizard-password");
  if (!keepDraft) {
    user.value = vpnWizard.server ? "" : view.accounts[0]?.username || "";
    password.value = "";
  }
  setVPNWizardPasswordVisible(false);
  password.required = vpnWizard.server || !view.accounts.length;
  password.minLength = vpnWizard.server ? 6 : 0;
  setConfigError(password, "", $("vpn-wizard-password-error"));
  localAttr(password, "placeholder", () => password.required ? "" : t("留空保留原密码"));
  localText($("vpn-wizard-account-status"), () => view.blocked ? t(view.blocked) : view.path +
    (vpnWizard.server ? " · " + t("已启用账号数") + " " + view.accounts.filter(account => !account.disabled).length : ""));
  const list = $("vpn-wizard-account-list");
  localAttr(list, "aria-label", () => t("VPN 账号"));
  list.replaceChildren();
  list.hidden = !vpnWizard.server || !!view.blocked || !view.accounts.length;
  if (!list.hidden) {
    for (const account of view.accounts) {
      const item = document.createElement("li");
      const name = document.createElement("span");
      localText(name, () => account.username + (account.disabled ? " · " + t("已禁用") : ""));
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "secondary";
      localText(remove, () => t("删除"));
      localAttr(remove, "aria-label", () => t("删除 VPN 账号") + " " + account.username);
      remove.addEventListener("click", () => {
        if (window.confirm(t("确认删除 VPN 账号？") + " " + account.username)) {
          return runVPNWizard("delete-account", {username:account.username});
        }
      });
      item.append(name, remove);
      list.append(item);
    }
  }
  $("vpn-wizard-account-form").hidden = !!view.blocked;
}

async function runVPNWizard(action, details) {
  const wizard = vpnWizard;
  const start = action === "apply-start";
  const testing = action === "test" || action === "address-test";
  if (!wizard || wizard.busy || wizard.server && wizard.serverFilesState !== "ready" || vpnAccountsBusy || configSaving || serviceRestarting ||
      (start && vpnControlBusy) || (wizard.server && (start || testing)) ||
      state.role !== (wizard.server ? "server" : "client")) return;
  const controls = $("vpn-wizard").querySelectorAll("button, input, select");
  const enabled = Array.from(controls).filter(control => !control.disabled);
  const run = epoch;
  const restart = start && vpnIsRunning(vpnControlHealth);
  let applied = false;
  if (start) vpnControlBusy = true;
  wizard.busy = configSaving = true;
  wizard.testingAddress = action === "address-test";
  if (wizard.addressTest) wizard.addressTest.result.hidden = true;
  updateVPNWizardAddressTest();
  enabled.forEach(control => control.disabled = true);
  setConfigBusy(true);
  $("vpn-wizard-result").hidden = true;
  try {
    if (wizard.revision !== revision) throw new Error(t("配置已变化，请重新打开向导。"));
    if (action === "generate-tls" && wizard.server && wizard.testCertificate) {
      const {host, expires} = wizard.testCertificate;
      const expiry = new Date(expires.value);
      if (!host.value.trim()) {
        wizard.errorFocus = host;
        throw new Error(t("请填写有效的 IP 或域名，不含协议、端口或路径"));
      }
      if (!(expiry.getTime() > Date.now())) {
        wizard.errorFocus = expires;
        throw new Error(t("请选择晚于当前时间的证书过期时间"));
      }
      const result = await api("vpn-test-certificate", {method:"POST", body:JSON.stringify({
        host:host.value.trim(), expires:expiry.toISOString(), revision:wizard.revision
      })});
      if (run !== epoch || wizard !== vpnWizard) return;
      for (const key of ["vpn-tls-cert","vpn-tls-key"]) {
        const field = wizard.fields.get(key), file = result.files[key];
        wizard.serverFiles[key] = {...file, generated:true};
        field.input.value = file.path;
        clearVPNWizardFieldError(key);
        localText(field.upload, () => t("上传覆盖"));
        field.upload.disabled = false;
      }
      vpnWizardResult(() => t("测试证书和私钥已填入，保存并应用后生效。") + " · " + result.host + " · " + expiry.toLocaleString());
    } else if (action === "ice" && !wizard.server) {
      const field = wizard.fields.get("vpn-ice-servers-file");
      if (!field || field.entry.overridden) return;
      clearVPNWizardFieldError(field.entry.key);
      vpnWizardResult(() => t("正在上传…"));
      const result = await importICEFile(details.selected);
      if (run !== epoch || wizard !== vpnWizard) return;
      field.input.value = result.path;
      field.input.dispatchEvent(new Event("input"));
      vpnWizardResult(() => t("上传完成，请保存并应用配置。"));
    } else if (action === "server-file") {
      clearVPNWizardFieldError(details.key);
      const {key, selected} = details;
      const file = wizard.serverFiles[key];
      const field = wizard.fields.get(key);
      if (!file || (file.revision && field.input.value !== file.path) ||
          (!file.revision && field.entry.overridden)) return;
      if (selected.size > 256 * 1024) throw new Error(t("文件过大"));
      vpnWizardResult(() => t("正在上传…"));
      const content = await selected.text();
      if (run !== epoch) return;
      const result = await api("vpn-server-files", {method:"PUT",
        body:JSON.stringify({field:key, ...(file.generated && file.path ? {path:file.path} : {}), revision:file.revision || "", content,
          ...(!file.revision ? {create:true} : {})})});
      if (run !== epoch) return;
      wizard.serverFiles[key] = {...result, generated:file.generated};
      field.input.value = result.path;
      localText($("pending-label"), () => t("已保存 · 待应用"));
      vpnWizardResult(() => t(result.live_applied?"接入授权已保存并在线生效，无需重启。":"上传完成，请保存并应用配置。"));
    } else if (action === "pin") {
      const path = await confirmVPNCertificate(wizard.fields.get("vpn-server").input.value.trim());
      if (!path || run !== epoch || wizard !== vpnWizard) return;
      wizard.fields.get("vpn-tls-ca").input.value = path;
      wizard.fields.get("vpn-tls-skip-verify").input.checked = false;
      const peerSkip = wizard.fields.get("vpn-peer-skip-verify");
      if (peerSkip && !peerSkip.entry.overridden) peerSkip.input.checked = false;
      wizard.imports.get("ca").file.value = "";
      clearVPNWizardFieldError("vpn-tls-ca");
      wizard.updatePeer();
      vpnWizardResult(() => t("文件已导入，路径已填入向导。"));
    } else if (wizard.imports.has(action)) {
      clearVPNWizardFieldError(action === "key" ? "vpn-key-file" : "vpn-tls-ca");
      const result = await importVPNWizardFile(action);
      if (run !== epoch) return;
      wizard.fields.get(action === "key" ? "vpn-key-file" : "vpn-tls-ca").input.value = result.path;
      if (wizard.server) {
        wizard.serverFiles["vpn-key-file"] = result;
        localText($("pending-label"), () => t("已保存 · 待应用"));
      }
      const {file, secret} = wizard.imports.get(action);
      file.value = "";
      if (secret) secret.value = "";
      vpnWizardResult(() => t(wizard.server ? "服务端 VPN 文件已覆盖，请保存并应用配置。" :
        action === "key" ? "共享密钥已导入。" : "文件已导入，路径已填入向导。"));
    } else if (action === "account") {
      if (wizard.server) {
        await api("vpn-server-validate", {method:"POST", body:JSON.stringify({
          fields:vpnWizardEdits(0), revision:wizard.revision, parameters:true,
        })});
        if (run !== epoch) return;
      }
      showVPNWizardStep(1);
      $("vpn-wizard-account-form").hidden = true;
      $("vpn-wizard-account-list").hidden = true;
      localText($("vpn-wizard-account-status"), () => "");
      if (!wizard.server) {
        const data = await api("vpn-profiles");
        if (run !== epoch) return;
        renderWizardProfiles(data);
      }
      // A broken current credentials file must not block choosing another server.
      const view = await api("vpn-accounts").catch(error => {
        if (wizard.server) throw error;
        return {accounts:[], blocked:errorText(error)};
      });
      if (run === epoch) renderVPNWizardAccount(view);
    } else if (action === "review") {
      await api("vpn-server-validate", {method:"POST", body:JSON.stringify({
        fields:vpnWizardEdits(), revision:wizard.revision, parameters:false,
      })});
      if (run === epoch) showVPNWizardStep(vpnWizardFinishStep());
    } else if (action === "credentials" || action === "delete-account") {
      if (!wizard.account || wizard.account.blocked || wizard.selectedProfile || wizard.addingProfile) return;
      const deleting = action === "delete-account";
      if (deleting && !wizard.server) return;
      const username = deleting ? details.username : $("vpn-wizard-user").value.trim();
      const password = deleting ? "" : $("vpn-wizard-password").value;
      if (!deleting && wizard.server && Array.from(password).length < 6) {
        const message = t("密码至少需要 6 个字符");
        setConfigError($("vpn-wizard-password"), message, $("vpn-wizard-password-error"));
        wizard.errorFocus = $("vpn-wizard-password");
        throw new Error(message);
      }
      if (!deleting && (configByteLength(username) > 128 || configByteLength(password) > 1024)) {
        throw new Error(t("VPN 用户名或密码超过允许长度"));
      }
      const data = await api("vpn-accounts", {method:"PUT", body:JSON.stringify({
        action:deleting ? "delete" : wizard.server ? "create" : "save",
        username, password, revision:wizard.account.revision,
      })});
      if (run !== epoch) return;
      syncVPNAccountConfig(data);
      wizard.revision = revision;
      updateVPNRestartPending(data);
      renderVPNWizardAccount(data, deleting);
      if (!wizard.server && data.config_changed) {
        const profiles = await api("vpn-profiles");
        if (run !== epoch) return;
        renderWizardProfiles(profiles);
      }
      vpnWizardResult(() => t(deleting ? "VPN 账号已删除。" : data.live_applied ? "VPN 账号变更已立即生效。" :
        wizard.server ? "VPN 账号已保存，下次启动 VPN 时生效。" : "VPN 账号已保存，重启 VPN 后生效"));
    } else {
      if (action === "address-test" && wizardCredentialsPending()) {
        throw new Error(t("请先保存输入的 VPN 凭据，或清除未保存的修改。"));
      }
      const throughStep = action === "address-test" ? 1 : Infinity;
      const fields = vpnWizardEdits(throughStep);
      if (testing) {
        const peer = wizard.fields.get("vpn-peer-mode");
        if (action === "address-test" && peer && !peer.entry.overridden) fields["vpn-peer-mode"] = "relay";
        for (const [kind, imported] of wizard.imports) {
          if (!vpnWizardFieldActive(kind === "ca" ? "vpn-tls-ca" : "vpn-key-file", throughStep)) continue;
          if (imported.file.value || imported.secret?.value.trim()) {
            const error = new Error(t("请先导入所选文件或输入的密钥，或清除输入。"));
            error.fieldErrors = {[kind === "key" ? "vpn-key-file" : "vpn-tls-ca"]:error.message};
            throw error;
          }
        }
        if (action === "address-test") vpnWizardAddressResult(() => t("正在测试 VPN 连接、认证和数据报回显…"));
        else vpnWizardResult(() => t("正在测试 VPN 连接、认证和数据报回显…"));
        const result = await api("vpn-test", {method:"POST", body:JSON.stringify(wizardProfilePayload({fields}))});
        if (run === epoch) {
          if (action === "address-test") vpnWizardAddressResult(() => vpnTestText(result), !result.ok);
          else vpnWizardResult(() => vpnTestText(result), !result.ok);
        }
        return;
      }
      const result = await api("config", {method:"PUT", body:JSON.stringify(wizardProfilePayload(configPayload(fields, true)))});
      if (run !== epoch) return;
      wizard.revision = revision = result.revision;
      syncSavedVPNFields({...fields, ...result.synced_fields}, result.requires_restart);
      if (wizard.selectedProfile) {
        vpnAccountsView = null;
        $("vpn-account-password").value = "";
      }
      updateVPNRestartPending(result);
      if (result.runtime) renderRuntime(result.runtime);
      if (result.service_restart_required) await restartSavedMappings(result);
      if (run !== epoch) return;
      wizard.revision = revision;
      applied = true;
      if (start) {
        vpnWizardResult(() => t(restart ? "VPN 配置已应用，正在重启 VPN…" : "VPN 配置已应用，正在启动 VPN…"));
        if (restart || vpnIsRunning(vpnControlHealth)) {
          const stopped = await api("vpn-stop", {method:"POST", body:"{}"});
          if (run !== epoch) return;
          if (stopped.runtime) renderRuntime(stopped.runtime);
        }
        const started = await api("vpn-start", {method:"POST", body:"{}"});
        if (run !== epoch) return;
        wizard.watchConnection = true;
        showVPNWizardStep(vpnWizardFinishStep() + 1);
        renderVPNWizardConnection(started.runtime?.vpn || {state:"starting"});
        if (started.runtime) renderRuntime(started.runtime);
        return;
      }
      wizard.watchConnection = wizard.server;
      showVPNWizardStep(vpnWizardFinishStep() + 1);
      if (wizard.server) renderVPNWizardConnection(vpnControlHealth);
      vpnWizardResult(() => t(wizard.server ? "VPN 配置已应用，请查看监听状态。"
        : "VPN 配置已应用。请前往实时概览查看状态，或启动已停止的 VPN。"));
    }
  } catch (error) {
    if (run === epoch) {
      if (action === "address-test") vpnWizardAddressResult(() => errorText(error), true);
      showVPNWizardFieldErrors(error, action === "server-file" ? details.key :
        action === "key" ? "vpn-key-file" : action === "ca" ? "vpn-tls-ca" : action === "ice" ? "vpn-ice-servers-file" : null);
      if (action !== "address-test") vpnWizardResult(() => [...(start && applied ? [t("VPN 配置已应用，启动或重启失败")] : []),
        errorText(error)].join(" · "), true);
    }
  } finally {
    wizard.busy = configSaving = false;
    wizard.testingAddress = false;
    if (start) vpnControlBusy = false;
    enabled.forEach(control => control.disabled = false);
    setConfigBusy(serviceRestarting);
    wizard.errorFocus?.focus();
    wizard.errorFocus = null;
    updateVPNWizardAddressTest();
  }
}

function wizardCredentialsPending() {
  if ($("vpn-wizard-account-form").hidden || !vpnWizard.account) return false;
  const saved = vpnWizard.server ? "" : vpnWizard.account.accounts[0]?.username || "";
  return !!$("vpn-wizard-password").value || $("vpn-wizard-user").value !== saved;
}

function nextVPNWizardStep() {
  if (!vpnWizard || vpnWizard.busy || configSaving || serviceRestarting || vpnWizard.server && vpnWizard.serverFilesState !== "ready") return;
  if (vpnWizard.step === 1 && vpnWizard.addingProfile) return;
  if (vpnWizard.step === 0 || (!vpnWizard.server && vpnWizard.step === 1)) {
    for (const [kind, {file, secret}] of vpnWizard.imports) {
      const key = kind === "ca" ? "vpn-tls-ca" : "vpn-key-file";
      if (!vpnWizardFieldActive(key, vpnWizard.step)) continue;
      if (file.value || secret?.value.trim()) {
        vpnWizardResult(() => t("请先导入所选文件或输入的密钥，或清除输入。"), true);
        return;
      }
    }
    try { vpnWizardEdits(vpnWizard.step); }
    catch (error) {
      showVPNWizardFieldErrors(error);
      vpnWizardResult(() => errorText(error), true);
      return;
    }
    if (vpnWizard.step === 0) {
      if (!vpnWizard.server && vpnWizard.account) return showVPNWizardStep(1);
      return runVPNWizard("account");
    }
  }
  if (vpnWizard.step === 1 && wizardCredentialsPending()) {
    vpnWizardResult(() => t("请先保存输入的 VPN 凭据，或清除未保存的修改。"), true);
    return;
  }
  if (vpnWizard.server) {
    if (vpnWizard.step === 1) return showVPNWizardStep(2);
    if (vpnWizard.step === 2 && vpnWizard.optional[2].value === "configure") {
      const error = vpnWizard.addressPlanner?.prepareNext();
      if (error) { vpnWizardResult(() => error, true); return; }
    }
    try { vpnWizardEdits(vpnWizard.step); }
    catch (error) { showVPNWizardFieldErrors(error); vpnWizardResult(() => errorText(error), true); return; }
    if (vpnWizard.step === 2) return showVPNWizardStep(3);
    return runVPNWizard("review");
  }
  if (vpnWizard.step === 1) return showVPNWizardStep(2);
  try { vpnWizardEdits(); }
  catch (error) { showVPNWizardFieldErrors(error); vpnWizardResult(() => errorText(error), true); return; }
  showVPNWizardStep(vpnWizardFinishStep());
}
$("vpn-wizard-next").addEventListener("click", nextVPNWizardStep);
$("vpn-wizard-skip").addEventListener("click", () => {
  if (!vpnWizard || vpnWizard.busy || configSaving || serviceRestarting || ![1, 2, 3].includes(vpnWizard.step)) return;
  if (!vpnWizard.server) {
    const peer = vpnWizard.fields.get("vpn-peer-mode");
    if (vpnWizard.step !== 2 || peer?.entry.overridden) return;
    if (peer) peer.input.value = "relay";
    vpnWizard.updatePeer();
    return nextVPNWizardStep();
  }
  if (vpnWizard.step === 1) {
    $("vpn-wizard-user").value = $("vpn-wizard-password").value = "";
    setConfigError($("vpn-wizard-user"), "");
    setConfigError($("vpn-wizard-password"), "", $("vpn-wizard-password-error"));
    return showVPNWizardStep(2);
  }
  const choice = vpnWizard.optional[vpnWizard.step]; choice.value = "skip"; choice.fields.hidden = true;
  return nextVPNWizardStep();
});
$("vpn-wizard-back").addEventListener("click", () => showVPNWizardStep(vpnWizard.step - 1));
$("vpn-wizard-account-form").addEventListener("submit", event => {
  event.preventDefault();
  runVPNWizard("credentials");
});
$("vpn-wizard-test").addEventListener("click", () => runVPNWizard("test"));
$("vpn-wizard-apply").addEventListener("click", () => runVPNWizard("apply"));
$("vpn-wizard-apply-start").addEventListener("click", () => runVPNWizard("apply-start"));
$("vpn-wizard-overview").addEventListener("click", () => showAdminTab("overview"));
$("vpn-wizard-mesh-settings").addEventListener("click", () => {
  if (!vpnWizard?.server) return;
  showAdminTab("configuration", "vpn");
  const entry = configInputs.find(item => item.key === "vpn-mesh-access-file");
  if (entry) { revealConfigField(entry); entry.input.focus(); entry.input.scrollIntoView?.({block:"center"}); }
});
bindVPNPasswordToggle($("vpn-wizard-password"), $("vpn-wizard-toggle-password"));
$("vpn-wizard-password").addEventListener("input", () => {
  const password = $("vpn-wizard-password");
  const message = vpnWizard?.server && password.value && Array.from(password.value).length < 6
    ? t("密码至少需要 6 个字符") : "";
  setConfigError(password, message, $("vpn-wizard-password-error"));
});

function showConfigSaveError(error, selected = null) {
  const errors = {...(error.fieldErrors || {})};
  const mode = configInputs.find(row => row.key === "vpn-mode");
  if (!Object.keys(errors).length && (selected?.key === "vpn-mode" || mode?.dirty)) errors["vpn-mode"] = errorText(error);
  revealConfigSection(configInputs.find(row => errors[row.key])?.section);
  for (const row of configInputs) {
    if (!row.input || !errors[row.key]) continue;
    setConfigError(row.input,t(errors[row.key]),row.error);
    revealConfigField(row);
  }
  const first=configInputs.find(row=>row.input&&errors[row.key]);
  if(first){const focus=()=>{if(!configInputs.includes(first))return;first.input.focus?.();first.input.scrollIntoView?.({block:"center",behavior:"smooth"});first.input.reportValidity?.()};if(first.input.disabled)Promise.resolve().then(focus);else focus()}
  notice(() => errorText(error),true);
}
async function api(path, options = {}) {
  const controller = new AbortController(),
    timer = setTimeout(() => controller.abort(), 20000);
  try {
    const {responseType, ...requestOptions} = options;
    const r = await fetch("api/" + path, {
      ...requestOptions,
      credentials: "same-origin",
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": state.csrf || "",
        ...(options.headers || {}),
      },
    });
    if (r.ok && responseType === "blob") {
      if (!r.headers.get("Content-Type")?.startsWith("application/zip")) throw new Error(t("服务器未返回有效的证书包"));
      return await r.blob();
    }
    const data = await r.json();
    if (!r.ok) {
      if (r.status === 401 && path !== "login" && path !== "setup") {
        await refreshAuth();
      }
      const error = new Error(t(data.error) || t("请求失败"));
      error.status = r.status;
      error.fieldErrors = data.field_errors || {};
      throw error;
    }
    return data;
  } catch (e) {
    if (e.name === "AbortError") throw new Error(t("请求超时，请重试"));
    throw e;
  } finally {
    clearTimeout(timer);
  }
}
let vpnNoticeLive = false, vpnOperationVersion = 0;
function notice(text, bad = false) {
  vpnNoticeLive = false;
  $("notice").hidden = false;
  localText($("notice"), () => t(typeof text === "function" ? text() : text));
  $("notice").classList.toggle("bad", bad);
}
function errorText(e) {
  return t(e.message) || t("网络连接失败，请稍后重试");
}
function units(n, rate = false) {
  if (!Number.isFinite(n)) return "—";
  const list = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < list.length - 1) {
    n /= 1024;
    i++;
  }
  return (n < 10 && i ? n.toFixed(2) : n.toFixed(i ? 1 : 0)) + " " + list[i] + (rate ? "/s" : "");
}
function uptime(n) {
  if (n >= 86400) return Math.floor(n / 86400) + t(" 天 ") + Math.floor((n % 86400) / 3600) + t(" 小时");
  if (n >= 3600) return Math.floor(n / 3600) + t(" 小时 ") + Math.floor((n % 3600) / 60) + t(" 分");
  return Math.floor(n / 60) + t(" 分 ") + (n % 60) + t(" 秒");
}
async function refreshAuth() {
  const authEpoch = ++epoch;
  const status = await api("status");
  if (authEpoch !== epoch) return;
  state = status;
  renderVersion(state.version);
  $("dashboard").hidden = !state.authenticated;
  $("auth").hidden = state.authenticated;
  localText($("auth-error"), () => "");
  if (!state.authenticated) {
    renderSignedOut();
    return;
  }
  updateNavigationRole(state.role);
  localText($("role-title"), () => t(state.role === "server" ? "服务端" : "客户端"));
  localText($("side-role"), () => state.role === "server" ? t("服务端代理") : t("客户端代理"));
  localText($("user-label"), () => state.username);
  localText($("session-user"), () => state.username);
  $("account-user").value = state.username;
  localText($("session-duration"), () => uptime(Math.floor(state.session_timeout_seconds)));
  localText($("session-expiry"), () => new Date(state.expires).toLocaleString(sgateI18n.language()));
  previous = null;
  points = [];
  chartPointer = null;
  $("traffic-tooltip").hidden = true;
  try {
    await loadConfig();
  } catch (e) {
    notice(() => errorText(e), true);
  }
  const run = epoch;
  poll(run);
}

function renderSignedOut() {
  if ($("vpn-bundle").open) $("vpn-bundle").close();
  stopOnlineClients();
  if ($("vpn-online").hidden === false) showAdminTab("overview");
  clearDiagnostic();
  $("diagnostic-ip").value = "";
  vpnNoticeLive = false;
  vpnControlHealth = null;
  profileRevision = "";
  clearProfileForm();
  $("profile-list").replaceChildren();
  $("profile-status").textContent = "";
  clearCertificateManager();
  vpnRecoveryPrompted = false;
 vpnProbeState=null;
  vpnRestartFields.clear();
  clearTimeout(vpnRestartTracking?.timer);
  vpnRestartTracking = null;
  activeConfigSection = "";
  vpnAccountsView = null;
  vpnAccountsBusy = false;
  vpnWizard = null;
  $("vpn-wizard-user").value = $("vpn-wizard-password").value = "";
  setVPNWizardPasswordVisible(false);
  $("vpn-wizard-fields").replaceChildren();
  $("vpn-wizard-server-fields").replaceChildren();
  $("wizard-profile").replaceChildren();
  $("wizard-profile-details").textContent = "";
  $("vpn-wizard-p2p").replaceChildren();
  $("vpn-wizard-optional-summary").replaceChildren();
  $("vpn-wizard-account-form").hidden = true;
  $("vpn-wizard-account-list").replaceChildren();
  $("vpn-wizard-account-list").hidden = true;
  if ($("vpn-wizard").hidden === false) showAdminTab("overview");
  $("vpn-account-name").value = $("vpn-account-password").value = "";
  $("vpn-account-list").replaceChildren();
  vpnAccountPage = 1;
  vpnAccountQuery = $("vpn-account-query").value = "";
  $("vpn-account-empty").hidden = true;
  vpnAccountDirty = false;
  $("vpn-account-tools").hidden = true;
  $("vpn-account-disabled").checked = $("vpn-account-no-relay").checked = false;
  hideVPNAccountPasswords();
  $("vpn-account-form").hidden = true;
  $("vpn-account-test-result").hidden = true;
  localText($("vpn-accounts-path"), () => "");
  tunnelAccountsLoad++;
  tunnelAccountsRevision = "";
  tunnelAccountRows = [];
  tunnelAccountsEnabled = false;
  tunnelAccountsCanCreate = false;
  $("tunnel-accounts-nav").hidden = true;
  $("tunnel-account-list").replaceChildren();
  $("tunnel-account-create-mappings").replaceChildren();
  tunnelAccountCreateMappings = null;
  $("tunnel-account-name").value = $("tunnel-account-secret").value = "";
  localText($("tunnel-accounts-path"), () => "");
  // 退出后也清除隐藏页面中的配置草稿、密码和统计，避免共享浏览器继续显示。
  configInputs = [];
  revision = "";
  servicePID = 0;
  serverTunnelListeners = [];
  previous = null;
  points = [];
  $("traffic-ip").value = "";
  $("traffic-vpn-ip").value = "";
  $("traffic-vpn-transport").value = "all";
  renderTrafficPeers({ by_ip: [] });
  chartPointer = null;
  $("traffic-tooltip").hidden = true;
  $("config-fields").replaceChildren();
  for (const id of [
    "login-user",
    "login-pass",
    "login-confirm",
    "setup-token",
    "account-user",
    "account-current",
    "account-password",
    "account-confirm",
  ])
    $(id).value = "";
  for (const id of [
    "user-label",
    "session-user",
    "session-expiry",
    "config-path",
    "runtime-state",
    "noise-totals",
    "noise-observation",
    "noise-activity",
  ])
    localText($(id), () => "");
  $("notice").hidden = true;
  localText($("auth-error"), () => "");
  $("dashboard").hidden = true;
  $("auth").hidden = false;
  $("login-form").hidden = false;
  const setup = !!state.setup_required;
  localText($("auth-title"), () => setup ? t("创建首个管理员") : t("欢迎回来"));
  localText($("auth-help"), () => setup
    ? t("设置独立管理账号，并从下方指定文件中复制初始化令牌。")
    : t("登录后查看实时流量并管理代理配置。"));
  $("confirm-row").hidden = $("token-row").hidden = !setup;
  localText($("setup-token-path"), () => setup ? state.setup_token_file || "" : "");
  $("login-pass").minLength = setup ? 6 : 1;
  $("login-pass").autocomplete = setup ? "new-password" : "current-password";
  $("login-confirm").required = $("setup-token").required = setup;
  localText($("login-button"), () => setup ? t("创建账号并进入控制台 ↗") : t("登录控制台 ↗"));
}

async function logoutAdmin() {
  if (loggingOut) return;
  loggingOut = true;
  $("logout").disabled = true;
  try {
    // 服务端删除持久化会话并清除 Cookie 后才确认退出，失败时保留登录以便重试。
    await api("logout", { method: "POST", body: "{}" });
    epoch++;
    state = { authenticated: false };
    renderSignedOut();
    localText($("auth-help"), () => t("已安全退出，服务器上的本次登录会话已清理。"));
  } catch (error) {
    notice(() => errorText(error), true);
  } finally {
    loggingOut = false;
    $("logout").disabled = false;
  }
}
async function loadConfig() {
  const configEpoch = epoch;
  const data = await api("config");
  if (configEpoch !== epoch || !state.authenticated) return;
  if (!Array.isArray(data.fields))
    throw new Error(t("配置表单需要新版程序，请更新并重启 sgate 服务。"));
  revision = data.revision;
  updateVPNRestartPending(data);
  renderConfigFields(data.fields || [], {...(data.runtime || {}), vpn_support:data.vpn_support}, data.role);
  localText($("config-path"), () => data.path);
  localText($("pending-label"), () => data.requires_restart ? t("已保存 · 待应用") : t("配置文件已同步"));
  renderRuntime(data.runtime || {});
}
function renderVersion(version) {
  if (!version) return;
  for (const id of ["auth-version", "side-version"]) {
    const badge = $(id);
    badge.textContent = "v" + version;
    badge.hidden = false;
  }
}
function renderRuntime(rt) {
  renderVersion(rt.version);
  const buildInfo = $("build-info");
  buildInfo.hidden = !rt.version;
  localText(buildInfo, () => t("版本") + " " + (rt.version || "") + " · " +
    t("构建时间") + " " + (rt.build_time && rt.build_time !== "unknown" ? rt.build_time : t("未知")));
  if (typeof rt.vpn_mode === "string" && rt.vpn_mode !== appliedVPNMode) {
    appliedVPNMode = rt.vpn_mode;
    updateProxyMappingMode();
  }
  renderVPNControls(rt.vpn);
  if (Array.isArray(rt.websocket_listeners)) {
    serverTunnelListeners = rt.websocket_listeners;
    validateAllReverseMappings(false);
  }
  servicePendingListeners = rt.pending_listeners || [];
  servicePID = rt.pid || 0;
  $("restart-service").hidden = $("restart-service-help").hidden = !rt.service_restart_available;
  $("restart-service").disabled = serviceRestarting || !!rt.service_restart_pending;
  localText($("runtime-state"), () => (t("代理状态：") +
    (rt.running ? (rt.healthy===false ? t("运行中 · 降级") : t("运行中")) : t("未运行")) +
    t(" · 配置代次 ") +
    (rt.generation || "—") +
    t(" · 生效监听 ") +
    ((rt.listeners?.length ? rt.listeners.join(", ") : rt.listen) || "—") +
    (rt.cli_overrides?.length ? t(" · 命令行优先项：") + rt.cli_overrides.join(", ") : "") +
    (rt.listener_owner === "acl_master" ? t(" · 监听由 acl_master 管理") : "") +
    (rt.last_error ? " · " + rt.last_error : "") +
    noiseDescription(rt.noise)));
}
// 显示当前运行参数，避免把只保存的文件值误认为已经生效。
function noiseDescription(noise) {
  if (!noise) return "";
  const wait =
    noise.mode === "random" ? noise.interval_min + "～" + noise.interval_max : noise.interval;
  return (
    t(" · 本端白噪音：") +
    (noise.mode === "off"
      ? t("关闭")
      : wait +
        t("，WS 每批 / QUIC 每秒 ") +
        units(noise.min_bytes) +
        "～" +
        units(noise.max_bytes) +
        t("；传输中 ") +
        (noise.traffic === false ? t("不发") : t("发送")) +
        t("，空闲 ") +
        (noise.idle === false ? t("不发") : t("发送")) +
        t("，无连接 ") +
        (noise.empty === false ? t("不发") : t("发送")) +
        t("；空闲阈值 ") +
        (noise.idle_after || "1s"))
  );
}
function quicObservationText(data) {
 const q=data.quic;
 if(!q || !q.connections_total) return "";
 return t("QUIC 活跃连接：") + q.active_connections + t(" · 最大平滑 RTT：") +
 (q.active_connections ? Number(q.max_smoothed_rtt_ms || 0).toFixed(2)+" ms" : "—") +
 t(" · 丢包判定累计：") + q.lost_packets + t(" · QUIC 包累计发送：") + units(q.packet_tx_bytes) +
 t(" · 接收：") + units(q.packet_rx_bytes) + t(" · 业务重放：") + units(q.application_replay_bytes) + t(" · 网络流重传：") + units(q.retransmitted_stream_bytes||0) + t(" · 阻塞帧：") + ((q.connection_blocked_frames||0)+(q.stream_blocked_frames||0));
}
function vpnObservationText(v) {
 if (!v?.enabled) return t("独立 VPN") + " · " + t("已关闭");
 const names = {starting:"启动中",connecting:"连接中",connected:"已连接",reconnecting:"重连中",listening:"监听中",failed:"启动失败",stopped:"已停止"};
 const q=v.stats||{};
 return t("独立 VPN")+" · "+t(names[v.state]||v.state)+" · "+(v.device||"—")+" · "+(v.address||"")+" · "+(v.transport||"quic").toUpperCase()+(v.udp_address?" · UDP "+v.udp_address:"")+(v.tcp_address?" · TCP/WSS "+v.tcp_address:"")+" · "+(v.role==="client" ? t("虚拟 IP：")+(v.client_ip||t("等待服务端分配")) : (v.network||""))+
  " · "+t("活跃连接：")+(q.active_connections||0)+" · IP "+t("发送")+" "+units(q.tx_ip_bytes||0)+" / "+t("接收")+" "+units(q.rx_ip_bytes||0)+
  " · "+t("丢弃：")+(q.dropped_packets||0)+" · "+t("VPN 白噪音目标：")+units(v.noise_rate||0,true)+
  " · "+t("噪音累计发送/接收：")+units(q.noise_tx_bytes||0)+" / "+units(q.noise_rx_bytes||0)+
  " · "+t("传输中/空闲：")+(v.noise_traffic?t("发送"):t("不发"))+" / "+(v.noise_idle?t("发送"):t("不发"))+
  (q.noise_skipped_ticks?" · "+t("噪音暂停/让行采样：")+q.noise_skipped_ticks:"")+
  (q.noise_unsupported_connections?" · "+t("对端不支持白噪音，请更新两端程序：")+q.noise_unsupported_connections:"")+(v.last_error?" · "+v.last_error:"");
}
// The diagram is a local view: live routes plus fresh neighbor advertisements.
// Peer advertisements never turn an unreachable node into a reachable one.
function meshNodePath(node,self) {
 const path=node?.path;
 if(Array.isArray(path)&&path.length>=2&&path.length<=9&&path.length===node.hops+1&&path[0]===self?.id&&path[path.length-1]===node.id&&path.every(id=>typeof id==="string"&&id.length>0&&id.length<=253)&&new Set(path).size===path.length)return path;
 if(node?.hops===1)return [self.id,node.id];
 if(node?.hops===2&&typeof node.next_hop==="string"&&node.next_hop!==self.id&&node.next_hop!==node.id)return [self.id,node.next_hop,node.id];
 return [];
}
function meshNodeHops(node,self) {
 const path=meshNodePath(node,self),links=Array.isArray(node.path_links)?node.path_links:[];
 return path.slice(1).map((to,i)=>{
  const from=path[i],raw=links[i],valid=raw?.from===from&&raw?.to===to;
  const transport=valid&&["quic","udp","tcp","wss"].includes(raw.transport)?raw.transport:i===0&&["quic","udp","tcp","wss"].includes(node.transport)?node.transport:"";
  const age=valid&&Number.isFinite(raw.age_ms)&&raw.age_ms>=0?raw.age_ms:0;
  let state=valid&&["connected","disconnected","unknown","stale"].includes(raw.state)?raw.state:i===0&&node.online?"connected":"unknown";
  if(i>0&&age>=15000)state="stale";
  return {from,to,transport,state,source:i===0?"local":"peer",age_ms:age};
 });
}
function meshRouteText(node,self) {
 const path=meshNodePath(node,self);
 return (path.length?path:[self.id,...(node.next_hop?[node.next_hop]:[]),"…",node.id]).join(" → ");
}
function meshHopLabel(hop) {
 const labels={connected:"已连接",disconnected:"已断开",unknown:"未知",stale:"已过期"};
 return (hop.transport?hop.transport.toUpperCase():t("未知协议"))+" · "+t(labels[hop.state]||"未知");
}
function meshTopologyModel(input) {
 const byID=new Map();
 for(const node of Array.isArray(input)?input:[]){
  if(node&&typeof node.id==="string"&&node.id&&!byID.has(node.id)&&byID.size<64)byID.set(node.id,node);
 }
 const nodes=[...byID.values()].sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
 const self=nodes.find(n=>n.self);
 const edges=new Map(), rank={reported:0,relay:1,direct:2};
 const add=(from,to,kind,transport="",info=null)=>{
  if(from===to||!byID.has(from)||!byID.has(to))return;
  const key=JSON.stringify([from,to].sort());
  const old=edges.get(key);
  if(!old||rank[kind]>rank[old.kind]||rank[kind]===rank[old.kind]&&info&&(old.state==="unknown"&&info.state!=="unknown"||info.age_ms<(old.age_ms??Infinity)))edges.set(key,{from,to,kind,transport,...(info?{state:info.state,source:info.source,age_ms:info.age_ms}:{})});
 };
 if(self){
  for(const n of nodes){
   if(n.self)continue;
   if(n.online&&Array.isArray(n.path)&&meshNodePath(n,self).length){
    for(const [i,hop] of meshNodeHops(n,self).entries())add(hop.from,hop.to,i===0?"direct":"relay",hop.transport,hop);
   }else if(n.online&&n.hops===1)add(self.id,n.id,"direct",n.transport||"");
   if(n.online&&!Array.isArray(n.path)&&n.hops===2){
    const via=byID.get(n.next_hop);
    if(via?.online&&via.hops===1&&via.relay)add(via.id,n.id,"relay");
   }
   if(n.topology_known&&Array.isArray(n.neighbors))for(const peer of n.neighbors){
    if(peer!==self.id)add(n.id,peer,"reported");
   }
  }
 }
 return {nodes,self,edges:[...edges.values()]};
}
let vpnMeshView=null;
function renderVPNMeshTopology(v) {
 const container=$("vpn-mesh-topology");if(!container)return;
 const enabled=v?.enabled&&v.role==="server";
 container.hidden=!enabled;
 if(!enabled){container.replaceChildren();vpnMeshView=null;return}
 const model=meshTopologyModel(v.mesh_nodes),key=JSON.stringify([v.generation,model.nodes]);
 if(vpnMeshView?.key===key)return;
 const previousSelection=vpnMeshView?.selected,focused=document.activeElement?.dataset?.meshNode;
 const scrollTop=vpnMeshView?.scroll?.scrollTop,scrollLeft=vpnMeshView?.scroll?.scrollLeft;
 const previousPositions=vpnMeshView?.positions;
 container.replaceChildren();
 const heading=document.createElement("div");heading.className="mesh-topology-heading";
 const title=document.createElement("h3");localText(title,()=>t("服务节点拓扑"));heading.append(title);
 const count=document.createElement("span");count.className="muted";
 localText(count,()=>t("节点数：")+model.nodes.length+" · "+t("本节点可达：")+model.nodes.filter(n=>!n.self&&n.online).length);heading.append(count);container.append(heading);
 if(!model.self){
  const empty=document.createElement("p");empty.className="muted";
  localText(empty,()=>t(model.nodes.length?"服务端未提供本节点标识，请更新服务端。":"服务节点组网尚未运行或未配置。"));container.append(empty);
  vpnMeshView={key};return;
 }
 const legend=document.createElement("div");legend.className="mesh-topology-legend";
 for(const [kind,label] of [["direct","本节点直连"],["relay","中继路径"],["reported","对端通告链路"]]){
  const item=document.createElement("span"),line=document.createElement("i"),text=document.createElement("span");line.className="mesh-line-key "+kind;line.setAttribute("aria-hidden","true");localText(text,()=>t(label));item.append(line,text);legend.append(item);
 }
 container.append(legend);
 const scroll=document.createElement("div");scroll.className="mesh-map-scroll";scroll.tabIndex=0;
 localAttr(scroll,"aria-label",()=>t("服务节点拓扑，可滚动查看并选择节点"));
 const canvas=document.createElement("div");canvas.className="mesh-map";
 const columns=new Map();
 const maxHop=Math.max(1,...model.nodes.filter(n=>n.online).map(n=>Math.min(8,Number(n.hops)||0)));
 for(const n of model.nodes){const col=n.self?0:n.online?Math.max(1,Math.min(8,Number(n.hops)||1)):maxHop+1;if(!columns.has(col))columns.set(col,[]);columns.get(col).push(n)}
 const width=Math.max(960,(Math.max(...columns.keys())+1)*384),height=Math.max(250,...[...columns.values()].map(nodes=>nodes.length*94+64)),positions=new Map();
 canvas.style.width=width+"px";canvas.style.height=height+"px";
 for(const [column,nodes] of columns)nodes.forEach((n,i)=>positions.set(n.id,{x:24+column*384,y:32+(height-64-nodes.length*94)/2+i*94}));
 const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");svg.setAttribute("viewBox",`0 0 ${width} ${height}`);svg.setAttribute("preserveAspectRatio","none");svg.setAttribute("aria-hidden","true");svg.setAttribute("focusable","false");
 for(const edge of model.edges){
  let a=positions.get(edge.from),b=positions.get(edge.to);if(!a||!b)continue;
  if(a.x>b.x)[a,b]=[b,a];
  const x1=a.x+256,y1=a.y+37,x2=b.x,y2=b.y+37;
  const path=document.createElementNS("http://www.w3.org/2000/svg","path");
  path.setAttribute("d",a.x===b.x?`M ${x1} ${y1} C ${x1+28} ${y1}, ${x1+28} ${y2}, ${x1} ${y2}`:`M ${x1} ${y1} C ${(x1+x2)/2} ${y1}, ${(x1+x2)/2} ${y2}, ${x2} ${y2}`);
  path.setAttribute("class","mesh-edge "+edge.kind+(edge.state?" "+edge.state:""));svg.append(path);
  if(edge.state){
   const label=document.createElementNS("http://www.w3.org/2000/svg","text");label.setAttribute("x",String((x1+x2)/2));label.setAttribute("y",String((y1+y2)/2-9));label.setAttribute("text-anchor","middle");label.setAttribute("class","mesh-edge-label");localText(label,()=>meshHopLabel(edge));svg.append(label);
  }
 }
 canvas.append(svg);
 const details=document.createElement("div");details.className="mesh-node-details";details.setAttribute("aria-live","polite");
 const buttons=new Map();
 const stateLabel=n=>n.self?t("本节点"):!n.online?t("本节点不可达"):n.hops>1?t("中继可达"):t("直连");
 const view={key,scroll,positions,selected:model.nodes.some(n=>n.id===previousSelection)?previousSelection:model.self.id};vpnMeshView=view;
 const select=id=>{
  view.selected=id;const n=model.nodes.find(n=>n.id===id);if(!n)return;
  for(const [nodeID,button] of buttons){button.setAttribute("aria-pressed",String(nodeID===id));button.classList.toggle("selected",nodeID===id)}
  details.replaceChildren();
  const name=document.createElement("h4");name.textContent=n.id;details.append(name);
  const list=document.createElement("dl");
  const route=n.self?()=>t("本节点"):!n.online?()=>t("当前没有可用路径"):()=>meshRouteText(n,model.self);
  const fields=[["VPN IP",()=>n.ip||"—"],["连接状态",()=>stateLabel(n)],["当前路径",route],["本节点使用协议",()=>n.self?"—":(n.transport||"—").toUpperCase()],["外层端点",()=>n.endpoint||"—"],["中继能力",()=>t(n.relay?"已启用":"未启用")],["已知相邻节点",()=>n.topology_known?(Array.isArray(n.neighbors)&&n.neighbors.length?n.neighbors.join(", "):t("无")):t("邻接信息暂不可用")]];
  fields.push(["节点地址段",()=>n.pool||"—"]);
  if(!n.self&&n.connect&&(n.connect==="active"||n.hops===1))fields.push(["连接方式",()=>t(n.connect==="active"?"主动连接":"允许对端接入")]);
  if(!n.self&&n.hops===1&&n.initiator)fields.push(["连接发起节点",()=>n.initiator],["会话方向",()=>t(n.direction==="outbound"?"本节点发起":"对端发起")],["已建立连接数",()=>String(n.connections)]);
  if(n.error)fields.push(["连接信息",()=>n.error]);
  for(const [label,value] of fields){const dt=document.createElement("dt"),dd=document.createElement("dd");localText(dt,()=>t(label));localText(dd,value);list.append(dt,dd)}
  details.append(list);
  if(!n.self&&n.online){
   const heading=document.createElement("h4");localText(heading,()=>t("逐跳连接状态"));details.append(heading);
   const hops=meshNodeHops(n,model.self);
   if(!hops.length){const unknown=document.createElement("p");localText(unknown,()=>t("完整路径信息暂不可用，请更新路径中的节点。"));details.append(unknown)}
   else{
    const table=document.createElement("table");table.className="mesh-hop-table";
    for(const hop of hops){const row=document.createElement("tr"),edge=document.createElement("td"),state=document.createElement("td"),source=document.createElement("td");edge.textContent=hop.from+" → "+hop.to;localText(state,()=>meshHopLabel(hop));localText(source,()=>t(hop.source==="local"?"本机确认":"对端通告")+(hop.source==="peer"?" · "+(hop.age_ms/1000).toFixed(1)+" s":""));row.append(edge,state,source);table.append(row)}
    details.append(table);
   }
  }
 };
 for(const n of model.nodes){
  const pos=positions.get(n.id),button=document.createElement("button");button.type="button";button.className="mesh-node"+(n.self?" self":!n.online?" unreachable":n.hops>1?" relayed":"");button.dataset.meshNode=n.id;button.style.left=(pos.x/width*100)+"%";button.style.top=pos.y+"px";
  localAttr(button,"aria-label",()=>n.id+" · "+(n.ip||"")+" · "+stateLabel(n));button.title=n.id;
  const name=document.createElement("strong"),ip=document.createElement("span"),status=document.createElement("small");name.textContent=n.id;ip.textContent=n.ip||"—";
  localText(status,()=>stateLabel(n)+(n.self?"":n.online&&n.hops===1&&n.transport?" · "+n.transport.toUpperCase():n.online&&n.next_hop?" · "+n.next_hop:"")+(n.relay?" · "+t("可中继"):""));
  button.append(name,ip,status);button.addEventListener("click",()=>select(n.id));buttons.set(n.id,button);canvas.append(button);
 }
 scroll.append(canvas);container.append(scroll,details);
 const note=document.createElement("p");note.className="muted mesh-topology-note";
 localText(note,()=>t("本节点视角。灰色节点表示当前不可达；对端通告不代表完整集群视图。")+(model.nodes.length===1?" "+t("尚未配置其它服务节点。"):""));container.append(note);
 select(view.selected);
 const anchor=previousPositions?.has(view.selected)?view.selected:model.self.id;
 scroll.scrollTop=scrollTop===undefined?Math.max(0,positions.get(model.self.id).y-160):scrollTop+(previousPositions?.has(anchor)?positions.get(anchor).y-previousPositions.get(anchor).y:0);
 scroll.scrollLeft=scrollLeft||0;
 if(focused&&buttons.has(focused))buttons.get(focused).focus({preventScroll:true});
}

function renderVPNOverlay(v) {
 renderVPNMeshTopology(v);
 const container=$("vpn-overlay");if(!container)return;
 container.replaceChildren();
 const nodes=v?.mesh_nodes||[], paths=v?.peer_paths||[];
 container.hidden=!v?.enabled||(!nodes.length&&!paths.length&&!v?.turn);
 if(container.hidden)return;
 const title=document.createElement("h3");localText(title,()=>t("虚拟内网连接"));container.append(title);
 const table=document.createElement("table"),head=document.createElement("thead"),header=document.createElement("tr");
 for(const label of ["节点 / VPN IP","连接状态","外层端点","链路质量"]){const th=document.createElement("th");localText(th,()=>t(label));header.append(th)}
 head.append(header);table.append(head);const body=document.createElement("tbody");
 const pathLabel=state=>state==="direct"?"直连":state==="turn"?"TURN 中继":"中转";
 const rows=[...nodes.map(n=>[n.id+" / "+n.ip,n.online?"在线":"离线",(n.transport?n.transport.toUpperCase()+" · ":"")+n.endpoint,n.error,n.hops>1?meshRouteText(n,nodes.find(n=>n.self)||{id:"?"}):""]),...paths.map(p=>[p.ip,p.tcp_state&&p.tcp_state!==p.state?"TCP "+pathLabel(p.tcp_state)+" / UDP "+pathLabel(p.state):pathLabel(p.state),p.data_endpoint?"TCP "+p.data_endpoint+" · UDP "+(p.udp_data_endpoint||p.endpoint):p.endpoint,p.error,p.direct_rtt_ms?Number(p.direct_rtt_ms).toFixed(1)+" ms / "+Number(p.relay_rtt_ms||0).toFixed(1)+" ms · "+(100*Number(p.probe_loss||0)).toFixed(1)+"%":""] )];
 for(const values of rows){const row=document.createElement("tr");for(let i=0;i<4;i++){const td=document.createElement("td");if(i===1)localText(td,()=>t(values[i]));else td.textContent=values[i===3?4:i]||"—";if(values[3])td.title=values[3];row.append(td)}body.append(row)}
 table.append(body);container.append(table);
 const q=v.stats||{},summary=document.createElement("p");summary.className="muted";
 localText(summary,()=>t("服务端组网发送/接收：")+units(q.overlay_tx_ip_bytes||0)+" / "+units(q.overlay_rx_ip_bytes||0)+" · "+t("客户端直连发送/接收：")+units(q.direct_tx_ip_bytes||0)+" / "+units(q.direct_rx_ip_bytes||0)+" · "+t("换网恢复：")+(q.network_changes||0));container.append(summary);
 if(v.turn){const turn=document.createElement("p");turn.className="muted";turn.textContent="TURN · "+[v.turn.udp,v.turn.tcp,v.turn.tls].filter(Boolean).join(" / ")+" · "+v.turn.allocations;container.append(turn)}
}
// Rates are local link payload rates, not remote destination throughput.
function meshTrafficRates(data, last) {
 const before=new Map((last?.health?.vpn?.mesh_nodes||[]).map(n=>[n.id,n]));
 const result=Object.create(null);
 for(const node of data.health?.vpn?.mesh_nodes||[]){
  const old=before.get(node.id),now=node.traffic,prev=old?.traffic;
  const sample={time_ms:data.time_ms};result[node.id]=sample;
  if(!node.online||node.hops!==1||!now||!prev||!now.generation||now.generation!==prev.generation||data.health.vpn.generation!==last?.health?.vpn?.generation||data.time_ms<=last.time_ms)continue;
  const seconds=(data.time_ms-last.time_ms)/1000;
  for(const [key,field] of [["meshTX","tx_ip_bytes"],["meshRX","rx_ip_bytes"]]){
   sample[key]=Number.isFinite(now[field])&&Number.isFinite(prev[field])&&now[field]>=prev[field]?(now[field]-prev[field])/seconds:null;
  }
 }
 return result;
}
function renderMeshTraffic(data,rates){
 const box=$("vpn-mesh-traffic");if(!box)return;
 box.replaceChildren();const vpn=data.health?.vpn;
 box.hidden=!vpn?.enabled||vpn.role!=="server"||!vpn.mesh_nodes?.length;if(box.hidden)return;
 const title=document.createElement("h3");localText(title,()=>t("服务节点实时流量"));box.append(title);
 const summary=document.createElement("p");summary.className="muted";
 const speed=v=>Number.isFinite(v)?units(v,true):t("采样中/未提供");
 localText(summary,()=>t("发送")+" "+speed(rates?.meshTX)+" · "+t("接收")+" "+speed(rates?.meshRX)+t(" · 累计发送 ")+units(vpn.stats?.overlay_tx_ip_bytes||0)+t(" · 累计接收 ")+units(vpn.stats?.overlay_rx_ip_bytes||0));box.append(summary);
 const table=document.createElement("table"),head=document.createElement("thead"),tr=document.createElement("tr");
 for(const label of ["服务节点","连接状态","发送速率","接收速率","累计发送","累计接收"]){const th=document.createElement("th");localText(th,()=>t(label));tr.append(th)}head.append(tr);table.append(head);
 const body=document.createElement("tbody");
 for(const node of vpn.mesh_nodes.filter(n=>!n.self)){
  const row=document.createElement("tr"),direct=node.online&&node.hops===1&&node.traffic;
  const values=[()=>node.id+(node.ip?" / "+node.ip:""),()=>!node.online?t("离线"):node.hops>1?t("中继可达")+" · "+node.next_hop:(node.transport||"").toUpperCase(),()=>direct?speed(rates?.byMeshNode?.[node.id]?.meshTX):"—",()=>direct?speed(rates?.byMeshNode?.[node.id]?.meshRX):"—",()=>direct?units(node.traffic.tx_ip_bytes):"—",()=>direct?units(node.traffic.rx_ip_bytes):"—"];
  for(const value of values){const td=document.createElement("td");localText(td,value);row.append(td)}body.append(row);
 }
 table.append(body);box.append(table);
 const note=document.createElement("p");note.className="muted";localText(note,()=>t("按本节点收发方向统计 IP 负载，不含协议开销、探测与控制消息；包含中继转发。中继目的节点的流量计入下一跳链路，不重复计数。链路重连后该链路累计清零，VPN 重建后组网累计清零。"));box.append(note);
}
function renderMeshPeers(data){
 const select=$("traffic-mesh-node"),selected=select.value||"";select.replaceChildren();
 const add=(value,label)=>{const option=document.createElement("option");option.value=value;localText(option,label);select.append(option)};
 add("",()=>t("全部相邻服务节点"));
 const nodes=(data?.health?.vpn?.mesh_nodes||[]).filter(n=>!n.self);
 for(const node of nodes)add(node.id,()=>node.id+(node.hops>1?" · "+t("中继可达"):!node.online?" · "+t("离线"):""));
 if(selected&&!nodes.some(n=>n.id===selected))add(selected,()=>selected+t("（已离线）"));select.value=selected;
}

function renderVPNClients(v) {
 renderVPNOverlay(v);
 const container=$("vpn-clients");if(!container)return;
 container.replaceChildren();container.hidden=v?.role!=="server"||!v?.enabled;
 if(container.hidden)return;
 const title=document.createElement("h3");localText(title,()=>t("在线 VPN 客户端"));container.append(title);
 const clients=Array.isArray(v.clients)?v.clients:[];
 if(!clients.length){const empty=document.createElement("p");empty.className="muted";localText(empty,()=>t("暂无在线 VPN 客户端"));container.append(empty);return}
 const table=document.createElement("table");const header=document.createElement("tr");
 for(const key of ["公网 IP（服务端所见）","VPN IP","传输协议"]){const cell=document.createElement("th");localText(cell,()=>t(key));header.append(cell)}
 const head=document.createElement("thead");head.append(header);table.append(head);
 const body=document.createElement("tbody");
 for(const client of clients){const row=document.createElement("tr");for(const value of [client.public_ip||"—",client.vpn_ip||"—",(client.transport||"quic").toUpperCase()]){const cell=document.createElement("td");cell.textContent=value;row.append(cell)}body.append(row)}
 table.append(body);container.append(table);
}
async function poll(run) {
  if (run !== epoch || !state.authenticated) return;
  try {
    const version = vpnOperationVersion;
    const data = await api("stats");
    if (run !== epoch) return;
    if (version !== vpnOperationVersion) {
      // An older snapshot must not undo an acknowledged operation.
      setTimeout(() => poll(run), 1000);
      return;
    }
    if (!previous) $("traffic-source").value = data.health?.vpn?.mode === "only" ? "vpn" : "proxy";
    const rates = trafficRates(data, previous);
    if (rates) {
      rates.byIP = peerTrafficRates(data, previous);
      rates.byVPNIP = vpnClientTrafficRates(data, previous);
      rates.byMeshNode = meshTrafficRates(data, previous);
    }
    if (!rates && previous) points = []; // 重启或计数回退后清除上一进程的时间序列。
    previous = data;
    if (rates) {
      points.push(rates);
      points = points.filter((point) => point.time_ms >= rates.time_ms - 60000).slice(-120);
    }
    renderTrafficPeers(data);
    localText($("tx-rate"), () => rates ? units(rates.totalTX, true) : t("采样中"));
    localText($("rx-rate"), () => rates ? units(rates.totalRX, true) : t("采样中"));
    renderVPNControls(data.health?.vpn);
    observeVPNRestart(data.health?.vpn);
    localText($("vpn-queue-summary"),()=>vpnQueueObservationText(data.health?.vpn));
    if($("vpn-summary")) localText($("vpn-summary"), () => vpnObservationText(data.health?.vpn));
    renderVPNClients(data.health?.vpn);
    renderMeshTraffic(data,rates);
    if($("quic-summary")) localText($("quic-summary"), () => quicObservationText(data));
    localText($("noise-observation"), () => noiseObservationText(data, rates));
    localText($("noise-activity"), () => noiseActivityText(data.noise_activity));
    const total = trafficTotals(data);
    localText($("tx-total"), () => t("累计发送 ") + units(total.tx));
    localText($("rx-total"), () => t("累计接收 ") + units(total.rx));
    const totalScope = $("traffic-total-scope");
    if (totalScope) totalScope.hidden = !data.health?.vpn?.enabled;
    localText($("noise-totals"), () => (t("噪音负载累计：发送 ") +
      units(data.noise_tx_bytes || 0) +
      t(" · 接收 ") +
      units(data.noise_rx_bytes || 0) +
      t("（收发两端独立配置）")));
    if($("memory-summary")) localText($("memory-summary"),()=>data.memory ? t("受管缓存预留：")+units(data.memory.reserved_bytes)+" / "+(data.memory.limit_bytes ? units(data.memory.limit_bytes) : t("不限"))+t(" · 预算拒绝：")+(data.memory.rejected_reservations||0) : "");
    if($("quic-health")) localText($("quic-health"),()=>data.health?.quic?.enabled ? "QUIC " + (data.health.quic.healthy ? t("正常") : t("恢复中")) + " · " + (data.health.quic.address||"") + (data.health.quic.healthy ? "" : " · "+(data.health.quic.last_error||"")) : "");
    localText($("connections"), () => data.connections);
    localText($("uptime"), () => uptime(data.uptime_seconds));
    localText($("live-status"), () => t("● 实时监测"));
    drawChart();
  } catch (e) {
    if (run === epoch) localText($("live-status"), () => t("● 数据更新中断"));
  }
  if (run === epoch && state.authenticated)
    setTimeout(() => poll(run), document.hidden ? 5000 : 1000);
}
// IP filtering affects the chart; summary cards retain process totals.
function peerTrafficRates(data, last) {
  const before = new Map((last?.by_ip || []).map((peer) => [peer.ip, peer]));
  const rates = Object.create(null);
  for (const peer of data.by_ip || []) {
    const old = before.get(peer.ip);
    rates[peer.ip] = trafficRates(
      { ...peer, time_ms: data.time_ms },
      old ? { ...old, time_ms: last.time_ms } : null,
    );
  }
  return rates;
}
function vpnClientTrafficRates(data, last) {
  const before = new Map((last?.health?.vpn?.clients || []).map((client) => [client.vpn_ip, client]));
  const rates = Object.create(null);
  for (const client of data.health?.vpn?.clients || []) {
    const old = before.get(client.vpn_ip);
    rates[client.vpn_ip] = { time_ms: data.time_ms, transport: client.transport };
    if (!old || !client.generation || client.generation !== old.generation || client.transport !== old.transport ||
        data.health.vpn.generation !== last?.health?.vpn?.generation) continue;
    const sample = trafficRates(
      { time_ms: data.time_ms, tx_bytes: 0, rx_bytes: 0, health: { vpn: client } },
      { time_ms: last.time_ms, tx_bytes: 0, rx_bytes: 0, health: { vpn: old } },
    );
    Object.assign(rates[client.vpn_ip], sample);
  }
  return rates;
}
function vpnClientLabel(client) {
  return client.vpn_ip + " (" + (client.public_ip || t("未知对端")) + ")";
}
function renderVPNPeers(data) {
  const select = $("traffic-vpn-ip");
  const selected = select.value || "";
  select.replaceChildren();
  const option = (value, label) => {
    const node = document.createElement("option");
    node.value = value;
    localText(node, label);
    select.append(node);
  };
  option("", () => t("全部 VPN 客户端"));
  const clients = data?.health?.vpn?.clients || [];
  for (const client of clients) option(client.vpn_ip, () => vpnClientLabel(client));
  if (selected && !clients.some((client) => client.vpn_ip === selected))
    option(selected, () => selected + t("（已离线）"));
  select.value = selected;
}
function peerLabel(ip) {
  return ip === "__other__" ? t("其他 IP（超出统计上限）")
    : ip === "__unknown__" ? t("未知对端") : ip;
}
function renderTrafficPeers(data) {
  const select = $("traffic-ip");
  const selected = select.value || "";
  select.replaceChildren();
  const option = (value, text) => {
    const node = document.createElement("option");
    node.value = value;
    localText(node, () => text());
    select.append(node);
  };
  option("", () => t("全部连接 IP"));
  const peers = data.by_ip || [];
  for (const peer of peers) option(peer.ip, () => peerLabel(peer.ip) + " · " + peer.connections + t(" 个连接"));
  if (selected && !peers.some((peer) => peer.ip === selected))
    option(selected, () => peerLabel(selected) + t("（已离线）"));
  select.value = selected;
  renderVPNPeers(data);
  renderMeshPeers(data);
  renderTrafficScope(data);
}
function renderTrafficScope(data = previous) {
  const client = (data?.health?.vpn?.role || state.role) === "client";
  $("traffic-source-summary").hidden = !client;
  $("traffic-source-p2p").hidden = !client;
  $("traffic-source-mesh").hidden = client;
  const isMesh = $("traffic-source").value === "mesh";
  const isP2P = $("traffic-source").value === "p2p";
  const isSummary = $("traffic-source").value === "summary";
  const dedicated = isMesh || isP2P || isSummary;
  $("traffic-mesh-node").hidden = !isMesh;
  $("traffic-metric").hidden = dedicated;
  $("noise-observation").hidden = dedicated;
  $("noise-activity").hidden = dedicated;
  $("traffic-filter-help").hidden = dedicated;
  const isVPN = $("traffic-source").value === "vpn";
  $("traffic-vpn-transport").hidden = !isVPN;
  $("traffic-vpn-ip").hidden = !isVPN || data?.health?.vpn?.role !== "server";
  $("traffic-ip").hidden = isVPN || dedicated;
  $("traffic-ip").disabled = isVPN || dedicated;
  $("traffic-transport").hidden = dedicated || isVPN || ["noise", "business"].includes($("traffic-metric").value);
  if (isSummary) {
    localText($("traffic-ip-summary"), () => t("总计包含代理、VPN 隧道和 P2P。各图纵轴独立缩放，悬停可对照同一时刻的速率。"));
    return;
  }
  if (isP2P || (isVPN && chartMetric().keys.includes("p2pTX"))) {
    const stats = data?.health?.vpn?.stats;
    const sample = points.at(-1);
    const value = (n, rate = false) => Number.isFinite(n) ? units(n, rate) : t("采样中/未提供");
    localText($("traffic-ip-summary"), () =>
      t("P2P 发送") + " " + value(sample?.p2pTX, true) + " · " + t("P2P 接收") + " " + value(sample?.p2pRX, true) +
      t(" · 累计发送 ") + value(stats?.direct_tx_ip_bytes) + t(" · 累计接收 ") + value(stats?.direct_rx_ip_bytes));
    return;
  }
  if(isMesh){
    const id=$("traffic-mesh-node").value,node=data?.health?.vpn?.mesh_nodes?.find(n=>n.id===id);
    const stats=id?node?.traffic:data?.health?.vpn?.stats;
    localText($("traffic-ip-summary"),()=> (id||t("全部相邻服务节点"))+t(" · 累计发送 ")+(id&&!stats?"—":units(stats?.[id?"tx_ip_bytes":"overlay_tx_ip_bytes"]||0))+t(" · 累计接收 ")+(id&&!stats?"—":units(stats?.[id?"rx_ip_bytes":"overlay_rx_ip_bytes"]||0))+(id&&node?.hops>1?" · "+t("流量计入下一跳链路")+" "+node.next_hop:""));
    return;
  }
  if (isVPN) {
    const ip = $("traffic-vpn-ip").hidden ? "" : $("traffic-vpn-ip").value;
    const client = data?.health?.vpn?.clients?.find((client) => client.vpn_ip === ip);
    const transport = $("traffic-vpn-transport").value || "all";
    const stats = transport === "all" || client?.transport === transport ? client?.stats : null;
    const protocolLabel = transport === "all" ? "" : " · " + transport.toUpperCase();
    localText($("traffic-ip-summary"), () => ip
      ? (client ? vpnClientLabel(client) : ip + t("（已离线）")) +
        t(" · 累计发送 ") + units((stats?.tx_ip_bytes || 0) + (stats?.noise_tx_bytes || 0)) +
        t(" · 累计接收 ") + units((stats?.rx_ip_bytes || 0) + (stats?.noise_rx_bytes || 0))
      + protocolLabel : chartMetric().title + protocolLabel);
    return;
  }
  const ip = $("traffic-ip").value;
  const peer = data?.by_ip?.find((peer) => peer.ip === ip);
  localText($("traffic-ip-summary"), () => ip
    ? peerLabel(ip) + " · " + (peer?.connections || 0) + t(" 个连接") +
      t(" · 累计发送 ") + units(peer?.tx_bytes || 0) + t(" · 累计接收 ") + units(peer?.rx_bytes || 0)
    : t("全部连接 IP"));
}
function chartSamples() {
  if (["summary", "p2p"].includes($("traffic-source").value)) return points;
  if($("traffic-source").value==="mesh"){
    const id=$("traffic-mesh-node").value;
    return id?points.map(p=>p.byMeshNode?.[id]||{time_ms:p.time_ms}):points;
  }
  if ($("traffic-source").value === "vpn") {
    const ip = $("traffic-vpn-ip").hidden ? "" : $("traffic-vpn-ip").value;
    const transport = $("traffic-vpn-transport").value || "all";
    return points.map((point) => vpnChartSample(point, ip, transport));
  }
  const ip = $("traffic-ip").value;
  if (!ip) return points;
  return points.map((point) => point.byIP?.[ip] || { time_ms: point.time_ms });
}
function vpnChartSample(point, ip, transport) {
  const sample = ip ? point.byVPNIP?.[ip] : point;
  if (transport === "all") return sample || { time_ms: point.time_ms };
  const samples = ip ? (sample ? [sample] : null)
    : point.vpnRole === "server" ? Object.values(point.byVPNIP || {}) : [point];
  const result = { time_ms: point.time_ms };
  if (!samples || samples.some((sample) => !(sample.transport || sample.vpnTransport))) return result;
  const matching = samples.filter((sample) => (sample.transport || sample.vpnTransport) === transport);
  for (const key of ["vpnTX", "vpnRX", "vpnNoiseTX", "vpnNoiseRX", "vpnTotalTX", "vpnTotalRX"]) {
    result[key] = matching.every((sample) => Number.isFinite(sample[key]))
      ? matching.reduce((sum, sample) => sum + sample[key], 0) : null;
  }
  return result;
}
function trafficTotals(data) {
  const vpn = data.health?.vpn?.stats;
  return {
    tx: data.tx_bytes + (vpn?.tx_ip_bytes ?? 0) + (vpn?.noise_tx_bytes ?? 0) + (vpn?.overlay_tx_ip_bytes ?? 0) + (vpn?.direct_tx_ip_bytes ?? 0),
    rx: data.rx_bytes + (vpn?.rx_ip_bytes ?? 0) + (vpn?.noise_rx_bytes ?? 0) + (vpn?.overlay_rx_ip_bytes ?? 0) + (vpn?.direct_rx_ip_bytes ?? 0),
  };
}
// 独立计算细分负载速率，不能从总流量曲线的高度推断噪音有无。
function trafficRates(data, last) {
  if (
    !last ||
    data.time_ms <= last.time_ms ||
    data.tx_bytes < last.tx_bytes ||
    data.rx_bytes < last.rx_bytes
  )
    return null;
  const seconds = (data.time_ms - last.time_ms) / 1000;
  const rate = (key) =>
    typeof data[key] === "number" && typeof last[key] === "number" && data[key] >= last[key]
      ? (data[key] - last[key]) / seconds
      : null;
  const transports = {};
  if (data.transports && last.transports) {
    for (const protocol of ["tcp", "quic"]) {
      for (const [direction, suffix] of [["tx", "TX"], ["rx", "RX"]]) {
        const key = direction + "_bytes";
        const next = data.transports[protocol]?.[key], before = last.transports[protocol]?.[key];
        transports[protocol + suffix] = Number.isFinite(next) && Number.isFinite(before) && next >= before
          ? (next - before) / seconds : null;
      }
    }
  }
  const vpnRates = {};
  for (const [key, field] of [["vpnTX", "tx_ip_bytes"], ["vpnRX", "rx_ip_bytes"], ["vpnNoiseTX", "noise_tx_bytes"], ["vpnNoiseRX", "noise_rx_bytes"], ["meshTX", "overlay_tx_ip_bytes"], ["meshRX", "overlay_rx_ip_bytes"], ["p2pTX", "direct_tx_ip_bytes"], ["p2pRX", "direct_rx_ip_bytes"]]) {
    const next = data.health?.vpn?.stats?.[field], before = last.health?.vpn?.stats?.[field];
    vpnRates[key] = Number.isFinite(next) && Number.isFinite(before) && next >= before && data.health?.vpn?.generation === last.health?.vpn?.generation ? (next - before) / seconds : null;
  }
  const tx = rate("tx_bytes"), rx = rate("rx_bytes");
  const vpnTotal = (ip, noise) => ip == null && noise == null ? null : (ip ?? 0) + (noise ?? 0);
  const vpnTotalTX = vpnTotal(vpnRates.vpnTX, vpnRates.vpnNoiseTX);
  const vpnTotalRX = vpnTotal(vpnRates.vpnRX, vpnRates.vpnNoiseRX);
  return {
    ...vpnRates,
    ...transports,
    vpnTotalTX,
    vpnTotalRX,
    vpnRole: data.health?.vpn?.role,
    vpnTransport: data.health?.vpn?.transport,
    totalTX: (tx ?? 0) + (vpnTotalTX ?? 0) + (vpnRates.meshTX ?? 0) + (vpnRates.p2pTX ?? 0),
    totalRX: (rx ?? 0) + (vpnTotalRX ?? 0) + (vpnRates.meshRX ?? 0) + (vpnRates.p2pRX ?? 0),
    time_ms: data.time_ms,
    tx,
    rx,
    noiseTX: rate("noise_tx_bytes"),
    noiseRX: rate("noise_rx_bytes"),
    businessTX: rate("business_tx_bytes"),
    businessRX: rate("business_rx_bytes"),
  };
}
function noiseObservationText(data, rates) {
  const value = (v) => (v == null ? t("采样中/未提供") : units(v, true));
  return (
    t("白噪音：发送 ") +
    value(rates?.noiseTX) +
    t(" · 接收 ") +
    value(rates?.noiseRX) +
    t("；累计发送 ") +
    units(data.noise_tx_bytes || 0) +
    t(" · 接收 ") +
    units(data.noise_rx_bytes || 0) +
    t("。业务负载：发送 ") +
    value(rates?.businessTX) +
    t(" · 接收 ") +
    value(rates?.businessRX) +
    t("。负载统计不含协议开销，包含通道重发。")
  );
}
function noiseActivityText(activity) {
  if (!activity) return t("当前运行程序未提供隧道忙闲状态，更新程序并重启后可查看暂停原因。");
  const offline = activity.offline
    ? t("离线保留 ") +
      activity.offline +
      t(" 个会话、") +
      activity.offline_streams +
      t(" 条业务连接，等待客户端重连；离线期间无法发送噪音。")
    : "";
  const disconnected = activity.last_disconnect
    ? t("最近隧道断开（") +
      new Date(activity.last_disconnect_ms).toLocaleTimeString(sgateI18n.language(), { hour12: false }) +
      "）：" +
      activity.last_disconnect +
      t("。")
    : "";
  if (!activity.tunnels) return t("没有在线隧道，无法发送白噪音。") + offline + disconnected;
  const buffered = activity.receive_buffer_bytes
    ? t("业务应用待接收 ") + units(activity.receive_buffer_bytes) + t("；隧道仍可读取噪音和心跳。")
    : "";
  const reasons = [
    ["suppressed_traffic", t("业务活跃暂停")],
    ["suppressed_idle", t("空闲策略关闭")],
    ["suppressed_empty", t("无业务连接策略关闭")],
    ["disabled", t("发送间隔关闭")],
  ]
    .filter(([key]) => activity[key] > 0)
    .map(([key, label]) => label + " " + activity[key] + t(" 条"));
  return (
    t("在线隧道 ") +
    activity.tunnels +
    t(" 条：业务活跃 ") +
    activity.traffic +
    t("，空闲 ") +
    activity.idle +
    t("，无业务连接 ") +
    activity.empty +
    t("；当前允许噪音 ") +
    activity.permitted +
    t(" 条。") +
    offline +
    buffered +
    (reasons.length
      ? t("暂停原因：") + reasons.join(t("、")) + t("。")
      : t("WS/WSS 按批发送，QUIC 按每秒速率平滑发送；暂停期间不积攒额度。")) +
    (activity.suppressed_traffic ? t("少量后台业务数据也会刷新空闲阈值。") : "")
  );
}
const summaryPanels = [
  { title: "总计", keys: ["totalTX", "totalRX"] },
  { title: "代理", keys: ["tx", "rx"] },
  { title: "VPN 隧道", keys: ["vpnTotalTX", "vpnTotalRX"] },
  { title: "P2P", keys: ["p2pTX", "p2pRX"] },
];
function chartMetric() {
  if ($("traffic-source").value === "summary") {
    return { panels: summaryPanels, title: t("汇总流量") };
  }
  if ($("traffic-source").value === "p2p") {
    return { keys: ["p2pTX", "p2pRX"], labels: ["P2P 发送", "P2P 接收"], title: t("P2P 流量带宽") };
  }
  if($("traffic-source").value==="mesh")return {keys:["meshTX","meshRX"],labels:["组网发送","组网接收"],title:t("服务节点组网带宽")};
  const metric = $("traffic-metric").value;
  if ($("traffic-source").value === "vpn") {
    // Peer links have their own transport and never carry VPN padding.
    if (previous?.health?.vpn?.role === "client" && metric !== "noise" &&
        ($("traffic-vpn-transport").value || "all") === "all") {
      const payload = metric === "business";
      return {
        keys: [...(payload ? ["vpnTX", "vpnRX"] : ["vpnTotalTX", "vpnTotalRX"]), "p2pTX", "p2pRX"],
        labels: ["隧道发送", "隧道接收", "P2P 发送", "P2P 接收"],
        title: payload ? t("VPN IP 负载带宽") : t("VPN 流量带宽"),
      };
    }
    switch (metric) {
      case "noise":
        return { keys: ["vpnNoiseTX", "vpnNoiseRX"], labels: ["VPN 噪音发送", "VPN 噪音接收"], title: t("VPN 白噪音负载带宽") };
      case "business":
        return { keys: ["vpnTX", "vpnRX"], labels: ["VPN IP 发送", "VPN IP 接收"], title: t("VPN IP 负载带宽") };
      default:
        return { keys: ["vpnTotalTX", "vpnTotalRX"], title: t("VPN 流量带宽") };
    }
  }
  switch (metric) {
    case "noise":
      return { keys: ["noiseTX", "noiseRX"], title: t("白噪音负载带宽") };
    case "business":
      return { keys: ["businessTX", "businessRX"], title: t("业务负载带宽") };
  }
  switch ($("traffic-transport").value) {
    case "tcp":
      return { keys: ["tcpTX", "tcpRX"], labels: ["TCP 发送", "TCP 接收"], title: t("TCP 网络带宽") };
    case "quic":
      return { keys: ["quicTX", "quicRX"], labels: ["QUIC 发送", "QUIC 接收"], title: t("QUIC 流带宽") };
    default:
      if (chartSamples().some((point) => Object.hasOwn(point, "tcpTX")))
        return { keys: ["tcpTX", "tcpRX", "quicTX", "quicRX"],
          labels: ["TCP 发送", "TCP 接收", "QUIC 发送", "QUIC 接收"], title: t("实时网络带宽") };
      return { keys: ["tx", "rx"], title: t("实时网络带宽") };
  }
}
const chartSeriesColors = ["#087e68", "#5a83d7", "#d07818", "#9455c8"];
function secondarySeries(key) {
  return key.startsWith("quic") || key.startsWith("p2p");
}
function chartSeriesColor(metric, index) {
  if (metric.canvas) return chartSeriesColors[index];
  return chartSeriesColors[secondarySeries(metric.keys[index]) ? 2 + index % 2 : index % 2];
}
function buildSummaryPanel(panel) {
  const card = document.createElement("section");
  const header = document.createElement("div");
  const title = document.createElement("strong");
  localText(title, () => t(panel.title));
  header.append(title);
  panel.rates = ["发送", "接收"].map((direction, i) => {
    const rate = document.createElement("span");
    rate.style.color = chartSeriesColors[i];
    header.append(rate);
    return (point) => localText(rate, () => t(direction) + " " + chartHoverRate(point?.[panel.keys[i]]));
  });
  panel.canvas = document.createElement("canvas");
  localAttr(panel.canvas, "aria-label", () => t(panel.title) + " · " + t("发送") + " / " + t("接收"));
  bindChartPointer(panel.canvas, panel);
  card.append(header, panel.canvas);
  $("traffic-summary-grid").append(card);
}
function renderChartSeries(metric) {
  $("traffic-legend").hidden = $("traffic-single").hidden = !!metric.panels;
  $("traffic-summary-grid").hidden = $("traffic-summary-time").hidden = !metric.panels;
  if (metric.panels) {
    $("traffic-tooltip").hidden = true;
    for (const panel of metric.panels) if (!panel.canvas) buildSummaryPanel(panel);
    return;
  }
  const labels = metric.labels || ["发送", "接收"];
  labels.forEach((label, i) => {
    for (const prefix of ["traffic-legend-label-", "traffic-tooltip-label-"]) {
      const element = $(prefix + i);
      if (element) localText(element, () => t(label));
    }
  });
  for (const i of [0, 1]) {
    for (const prefix of ["traffic-legend-dot-", "traffic-tooltip-dot-"]) {
      const dot = $(prefix + i);
      if (dot) dot.className = (secondarySeries(metric.keys[i]) ? "quic-" : "") + (i ? "rx-dot" : "tx-dot");
    }
  }
  for (const id of ["traffic-quic-legend", "traffic-tooltip-quic-tx-row", "traffic-tooltip-quic-rx-row"]) {
    if ($(id)) $(id).hidden = metric.keys.length < 4;
  }
}
// 绘制与命中使用同一套 CSS 像素坐标，不受高分屏 canvas 缩放影响。
function chartGeometry(w, h, c = $("traffic-chart").getContext("2d"), metric = chartMetric()) {
  const max = Math.max(
    1,
    ...chartSamples().flatMap((point) => metric.keys.map((key) => point[key]).filter(Number.isFinite)),
  ) * 1.18;
  const labels = Array.from({ length: 5 }, (_, i) => units(max * (1 - i / 4), true));
  c.font = "10px -apple-system, sans-serif";
  const labelWidth = Math.max(...labels.map((label) => c.measureText(label).width));
  const left = metric.canvas ? 82 : Math.max(67, Math.ceil(labelWidth) + 20),
    top = 12,
    right = w - 32,
    bottom = h - 32;
  return { left, top, right, bottom, height: bottom - top, width: right - left, max, labels };
}
// 统一使用采样时间映射横坐标；后台5秒采样和请求延迟不会压缩时间。
function chartTimeRange(samples = chartSamples()) {
  const end = samples.at(-1)?.time_ms ?? Date.now();
  return { start: end - 60000, end };
}
function chartPointX(point, geometry, range = chartTimeRange()) {
  return geometry.left + ((point.time_ms - range.start) / 60000) * geometry.width;
}
function chartPointIndex(pointer, geometry, samples = chartSamples()) {
  if (
    !pointer ||
    !samples.length ||
    geometry.width <= 0 ||
    pointer.x < geometry.left ||
    pointer.x > geometry.right ||
    pointer.y < geometry.top ||
    pointer.y > geometry.bottom
  )
    return -1;
  const range = chartTimeRange(samples);
  const time = range.start + ((pointer.x - geometry.left) / geometry.width) * 60000;
  if (time < samples[0].time_ms - 30000 / geometry.width || time > range.end) return -1;
  let nearest = -1,
    distance = Infinity;
  samples.forEach((point, index) => {
    if (point.time_ms < range.start || point.time_ms > range.end) return;
    const next = Math.abs(point.time_ms - time);
    if (next < distance) {
      nearest = index;
      distance = next;
    }
  });
  return nearest;
}
function drawChartTimeAxis(c, geometry) {
  const range = chartTimeRange();
  const first = Math.ceil(range.start / 5000) * 5000;
  const labelEvery = Math.max(1, Math.ceil(48 / (geometry.width / 12)));
  c.fillStyle = "#8a98a3";
  c.strokeStyle = "#dce5e9";
  for (let time = first, index = 0; time <= range.end; time += 5000, index++) {
    const x = chartPointX({ time_ms: time }, geometry, range);
    c.beginPath();
    c.moveTo(x, geometry.bottom);
    c.lineTo(x, geometry.bottom + 5);
    c.stroke();
    // 窄屏仍保留5秒刻度，仅减少文字以免重叠。
    if (index % labelEvery) continue;
    c.textAlign = "center";
    c.fillText(new Date(time).toLocaleTimeString(sgateI18n.language(), { hour12: false }), x, geometry.bottom + 20);
  }
}
function chartHoverRate(value) {
  if (!Number.isFinite(value)) return t("未提供");
  return value < 1024
    ? value.toLocaleString(sgateI18n.language(), { maximumSignificantDigits: 4 }) + " B/s"
    : units(value, true);
}
function drawChartHover(c, geometry, metric, point) {
  const tooltip = $("traffic-tooltip");
  if (!point || !metric.keys.some((key) => Number.isFinite(point[key]))) {
    tooltip.hidden = true;
    return;
  }
  const x = chartPointX(point, geometry);
  const y = (value) => geometry.bottom - (value / geometry.max) * geometry.height;
  c.beginPath();
  c.setLineDash([3, 3]);
  c.strokeStyle = "#8a98a3";
  c.lineWidth = 1;
  c.moveTo(x, geometry.top);
  c.lineTo(x, geometry.bottom);
  c.stroke();
  c.setLineDash([]);
  for (const [i, key] of metric.keys.entries()) {
    const color = chartSeriesColor(metric, i);
    if (!Number.isFinite(point[key])) continue;
    c.beginPath();
    c.arc(x, y(point[key]), 4, 0, Math.PI * 2);
    c.fillStyle = color;
    c.fill();
  }
  if (metric.canvas) return; // The four panels show rates in their headers.
  localText($("traffic-tooltip-time"), () => chartSampleTime(point));
  localText($("traffic-tooltip-tx"), () => chartHoverRate(point[metric.keys[0]]));
  localText($("traffic-tooltip-rx"), () => chartHoverRate(point[metric.keys[1]]));
  for (const [i, id] of [[2, "traffic-tooltip-quic-tx"], [3, "traffic-tooltip-quic-rx"]]) {
    if ($(id)) localText($(id), () => chartHoverRate(point[metric.keys[i]]));
  }
  tooltip.hidden = false;
  // 靠近边缘时将提示框收进图内，避免遮挡或溢出页面。
  const width = tooltip.offsetWidth,
    height = tooltip.offsetHeight;
  const anchorY = Math.min(
    ...metric.keys
      .map((key) => point[key])
      .filter(Number.isFinite)
      .map(y),
  );
  const top = anchorY - height - 12 >= 8 ? anchorY - height - 12 : anchorY + 12;
  tooltip.style.left = Math.max(8, Math.min(x + 12, geometry.right + 8 - width - 8)) + "px";
  tooltip.style.top = Math.max(8, Math.min(top, geometry.bottom + 10 - height - 8)) + "px";
}
function chartSampleTime(point) {
  return Number.isFinite(point?.time_ms)
    ? t("采样时间 ") + new Date(point.time_ms).toLocaleTimeString(sgateI18n.language(), { hour12: false })
    : t("采样中");
}
function clearChartHover() {
  const active = chartPointer !== null;
  chartPointer = null;
  $("traffic-tooltip").hidden = true;
  if (active) drawChart();
}
function bindChartPointer(canvas, panel) {
  canvas.addEventListener("pointermove", (event) => {
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return clearChartHover();
    const geometry = chartGeometry(canvas.clientWidth, canvas.clientHeight, canvas.getContext("2d"), panel);
    const next = {
      x: ((event.clientX - rect.left) * canvas.clientWidth) / rect.width,
      y: ((event.clientY - rect.top) * canvas.clientHeight) / rect.height,
      geometry,
    };
    const changed = chartPointIndex(next, geometry) !== chartPointIndex(chartPointer, chartPointer?.geometry || geometry);
    chartPointer = next;
    if (changed) drawChart();
  });
  canvas.addEventListener("pointerleave", clearChartHover);
  canvas.addEventListener("pointercancel", clearChartHover);
}
bindChartPointer($("traffic-chart"));
window.addEventListener("blur", clearChartHover);
function drawChart() {
  const metric = chartMetric();
  renderChartSeries(metric);
  localText($("traffic-chart-title"), () => t(metric.title));
  if (metric.panels) {
    // Resolve the time once using the hovered canvas, even when the grid columns differ by a pixel.
    const point = chartPointer && points[chartPointIndex(chartPointer, chartPointer.geometry, points)];
    const selected = point || points.at(-1);
    localText($("traffic-summary-time"), () => chartSampleTime(selected));
    for (const panel of metric.panels) {
      for (const update of panel.rates) update(selected);
      drawTrafficPlot(panel.canvas, panel, point);
    }
    return;
  }
  drawTrafficPlot($("traffic-chart"), metric);
}
function drawTrafficPlot(canvas, metric, selected) {
  if (!canvas.clientWidth) return;
  const ratio = window.devicePixelRatio || 1,
    w = canvas.clientWidth,
    h = canvas.clientHeight;
  canvas.width = Math.round(w * ratio);
  canvas.height = Math.round(h * ratio);
  const c = canvas.getContext("2d");
  c.scale(ratio, ratio);
  const geometry = chartGeometry(w, h, c, metric);
  const { left, top, right, bottom, height, width, max, labels } = geometry;
  for (let i = 0; i < 5; i++) {
    const y = top + (height * i) / 4;
    c.strokeStyle = "#eaf0f2";
    c.setLineDash([4, 4]);
    c.beginPath();
    c.moveTo(left, y);
    c.lineTo(right, y);
    c.stroke();
    c.fillStyle = "#8a98a3";
    c.textAlign = "right";
    c.fillText(labels[i], left - 12, y + 3);
  }
  c.setLineDash([]);
  drawChartTimeAxis(c, geometry);
  for (const i of [...metric.keys.keys()].reverse()) {
    const key = metric.keys[i], color = chartSeriesColor(metric, i);
    const segments = [[]];
    chartSamples().forEach((v) => {
      if (!Number.isFinite(v[key]) || v.time_ms < chartTimeRange().start) {
        if (segments.at(-1).length) segments.push([]);
        return;
      }
      segments.at(-1).push([chartPointX(v, geometry), bottom - (v[key] / max) * height]);
    });
    for (const coords of segments.filter((v) => v.length)) {
      c.beginPath();
      c.moveTo(coords[0][0], bottom);
      for (const p of coords) c.lineTo(...p);
      c.lineTo(coords.at(-1)[0], bottom);
      c.closePath();
      const gradient = c.createLinearGradient(0, top, 0, bottom);
      gradient.addColorStop(0, color + "25");
      gradient.addColorStop(1, color + "02");
      c.fillStyle = gradient;
      c.fill();
      c.beginPath();
      coords.forEach((p, i) => (i ? c.lineTo(...p) : c.moveTo(...p)));
      c.strokeStyle = color;
      c.lineWidth = 2;
      c.stroke();
      const last = coords.at(-1);
      c.beginPath();
      c.arc(last[0], last[1], 3, 0, Math.PI * 2);
      c.fillStyle = color;
      c.fill();
    }
  }
  if (!metric.canvas) selected = chartSamples()[chartPointIndex(chartPointer, geometry)];
  drawChartHover(c, geometry, metric, selected);
}
for (const id of ["traffic-source", "traffic-metric", "traffic-transport", "traffic-ip", "traffic-vpn-ip", "traffic-vpn-transport", "traffic-mesh-node"]) {
  $(id).addEventListener("change", () => {
    if (["traffic-source", "traffic-ip", "traffic-vpn-ip", "traffic-mesh-node"].includes(id)) chartPointer = null;
    renderTrafficScope();
    drawChart();
  });
}
$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  localText($("auth-error"), () => "");
  if (state.setup_required && $("login-pass").value !== $("login-confirm").value) {
    localText($("auth-error"), () => t("两次输入的密码不一致"));
    return;
  }
  const b = $("login-button");
  b.disabled = true;
  try {
    await api(state.setup_required ? "setup" : "login", {
      method: "POST",
      body: JSON.stringify({
        username: $("login-user").value,
        password: $("login-pass").value,
        setup_token: $("setup-token").value,
      }),
    });
    await refreshAuth();
  } catch (e) {
    localText($("auth-error"), () => errorText(e));
  } finally {
    b.disabled = false;
  }
});
$("logout").addEventListener("click", logoutAdmin);
let profileRevision = "", profileBusy = false;
async function confirmVPNCertificate(server) {
  const run = epoch;
  const cert = await api("vpn-certificate", {method:"POST",body:JSON.stringify({server})});
  if (run !== epoch || !window.confirm([server, "SHA-256", cert.fingerprint.match(/.{2}/g).join(":").toUpperCase(),
      t("请通过可信渠道与管理员核对指纹。确认后仅信任此证书，更换证书需重新确认。")].join("\n"))) return;
  const result = await api("vpn-client-file", {method:"POST",body:JSON.stringify({kind:"pin",content:cert.content})});
  return result.path;
}

let profileP2P = false;
function profileTrustText(server, skip, peerSkip, enabled = profileP2P) {
  if (enabled) return t(peerSkip ? "P2P 已设置跳过服务端证书校验" : "P2P 已开启，主连接和控制连接均校验服务端证书");
  return t(/^udp:/i.test(server) ? "UDP 控制连接校验证书" : skip ? "跳过主连接证书校验" : "校验服务端证书");
}
function updateProfileTLS() {
  const udp = $("profile-server").value.trim().toLowerCase().startsWith("udp://");
  $("profile-verification").hidden = $("profile-pin").hidden = udp;
  const skip = $("profile-skip").checked, peerSkip = $("profile-peer-skip").checked;
  const mode = editingProfile?.options?.["vpn-peer-mode"];
  const enabled = mode ? mode === "auto" : profileP2P;
  const unsafe = enabled ? peerSkip : !udp && skip;
  localText($("profile-trust-status"), () => profileTrustText(udp ? "udp:" : "", skip, peerSkip, enabled) +
    (unsafe ? " · " + t("服务端身份未验证。请勿在不可信网络中使用此设置。") : ""));
  $("profile-trust-status").classList.toggle("bad",unsafe);
}

let editingProfile = null;
function setProfileEditor(item) {
  editingProfile = item;
  $("profile-cancel").hidden = !item;
  $("profile-key").required = !item;
  localText($("profile-title"), () => t(item ? "编辑 VPN 服务器" : "添加 VPN 服务器"));
  localText($("profile-add"), () => t(item ? "保存修改" : "添加服务器"));
  localText($("profile-hint"), () => t(item ? "密钥和密码留空时保留原值。测试连接不会保存修改。" : "仅使用共享密钥时，账号和密码都留空。添加后不会自动切换。"));
  localAttr($("profile-key"), "placeholder", () => item ? t("留空保留原密钥") : "");
  localAttr($("profile-password"), "placeholder", () => item?.account ? t("留空保留原密码") : "");
}
function editVPNProfile(item) {
  clearProfileForm();
  setProfileEditor({...item,revision:profileRevision});
  $("profile-name").value = item.name;
  $("profile-server").value = item.server;
  $("profile-network").value = item.network;
  $("profile-user").value = item.username || "";
  $("profile-ca").value = item.ca || "";
  $("profile-skip").checked = !!item.skip_verify;
  $("profile-peer-skip").checked = !!item.peer_skip_verify;
  updateProfileTLS();
  $("profile-form").scrollIntoView?.({block:"nearest"});
  $("profile-server").focus();
}
function clearProfileForm() {
  setProfileEditor(null);
  $("profile-test-result").hidden = true;
  for (const key of ["name","server","network","key","file","user","password","ca","ca-file"]) $("profile-" + key).value = "";
  $("profile-skip").checked = $("profile-peer-skip").checked = false;
  updateProfileTLS();
}
function profileStatus(text, bad = false) {
  $("profile-status").classList.toggle("bad", bad);
  localText($("profile-status"), () => text);
}
$("profile-cancel").addEventListener("click", () => {
  clearProfileForm();
  $("profile-network").value = $("profile-network").defaultValue;
});
setProfileEditor(null);
function renderVPNProfiles(data) {
  profileP2P = !!data.p2p_enabled;
  updateProfileTLS();
  if (editingProfile && editingProfile.revision !== data.revision) clearProfileForm();
  profileRevision = data.revision;
  const network = $("profile-network");
  if (!network.value || (network.value === network.defaultValue && !$("profile-server").value)) {
    network.defaultValue = network.value = data.network || "";
  }
  const list = $("profile-list");
  list.replaceChildren();
  for (const item of data.items) {
    const row = document.createElement("div"), info = document.createElement("div");
    row.className = "info-card profile-row" + (item.active ? " profile-selected" : "");
    const name = document.createElement("strong"), server = document.createElement("code"), auth = document.createElement("small");
    name.textContent = item.name;
    server.textContent = item.server;
    localText(auth, () => t("VPN 子网") + " " + item.network + " · " + t(item.account ? "共享密钥和账号" : "仅共享密钥") +
      " · " + profileTrustText(item.server,item.skip_verify,item.peer_skip_verify,
        item.options?.["vpn-peer-mode"] ? item.options["vpn-peer-mode"] === "auto" : profileP2P) +
      (item.options ? " · " + bundleOptionsText(item.options) : "") +
      (item.ca ? " · " + item.ca : ""));
    info.append(name, server, auth);
    row.append(info);
    const actions = document.createElement("section"), testResult = document.createElement("small");
    actions.className = "profile-actions";
    testResult.hidden = true;
    testResult.className = "profile-probe";
    testResult.setAttribute("role","status");
    info.append(testResult);
    if (item.active) {
      const selected = document.createElement("strong");
      localText(selected, () => t("当前配置"));
      actions.append(selected);
    }
    const button = (label, handler, primary = false) => {
      const control = document.createElement("button");
      control.type = "button";
      control.className = primary ? "primary" : "secondary";
      localText(control, () => t(label));
      control.addEventListener("click", handler);
      actions.append(control);
    };
    button("编辑", () => editVPNProfile(item));
    button("测试连接", () => runVPNProfiles("test", item, testResult));
    if (!item.active) {
      button("切换", () => runVPNProfiles("select", item), true);
      button("移除", () => runVPNProfiles("remove", item));
    }
    row.append(actions);
    list.append(row);
  }
}
async function runVPNProfiles(action, item, rowResult) {
  if (action === "select" && item?.active) return;
  if (state.role !== "client" || profileBusy || configSaving || serviceRestarting || vpnControlBusy) return;
  const wizard = vpnWizard?.addingProfile && (action === "add" || action === "test") ? vpnWizard : null;
  const run = epoch, body = {action, revision:wizard ? wizard.profiles.revision : profileRevision};
  const status = wizard ? (message,bad) => vpnWizardResult(() => message,bad) : profileStatus;
  const testing = action === "test", result = rowResult || $("profile-test-result");
  const editing = !rowResult && (testing || action === "edit") && editingProfile;
  const applying = action === "select" || (action === "edit" && editing?.active);
  if (applying && configInputs.some(entry => entry.dirty)) return status(t("请先保存或撤销参数页的未保存修改。"), true);
  if (action === "edit" && editing?.active && !window.confirm(t("保存当前服务器将应用配置，运行中的 VPN 将重新连接。继续吗？"))) return;
  if (rowResult) {
    body.id = item.id;
  } else if (action === "add" || action === "edit" || testing) {
    if (editing) {
      body.id = editing.id;
      body.revision = editing.revision;
    }
    result.hidden = true;
    Object.assign(body, {peer_skip_verify:!!$("profile-peer-skip").checked,ca:$("profile-ca").value.trim(),skip_verify:!!$("profile-skip").checked,network:$("profile-network").value.trim(),name:$("profile-name").value.trim(), server:$("profile-server").value.trim(),
      key:$("profile-key").value.trim(), username:$("profile-user").value.trim(), password:$("profile-password").value});
    if (!editing?.account && !!body.username !== !!body.password) return status(t("请填写有效的用户名和密码，或将两项都留空"), true);
  } else if (item) {
    const prompt = action === "select"
      ? "切换会应用已保存的 VPN 参数，运行中的 VPN 将重新连接，已停止的 VPN 保持停止。确认切换？"
      : "仅从列表移除，保留磁盘上的密钥和凭据文件。确认移除？";
    if (!window.confirm(t(prompt) + "\n" + item.name + "\n" + item.server + (action === "select" && item.options ? "\n" + bundleOptionsText(item.options) : ""))) return;
    body.id = item.id;
  }
  profileBusy = true;
  const controls = Array.from($(wizard ? "vpn-wizard" : "vpn-profiles").querySelectorAll("input,button,select")).filter(control => !control.disabled);
  if (wizard) wizard.busy = true;
  let added;
  controls.forEach(control => control.disabled = true);
  if (applying) { configSaving = true; setConfigBusy(true); }
  status("");
  if (action === "select") {
    vpnOperationVersion++;
    renderVPNControls(vpnControlHealth);
    notice("正在切换 VPN 服务器…");
  }
  try {
    if (testing) {
      result.hidden = false;
      result.classList.toggle("bad",false);
      localText(result, () => t("正在测试 VPN 连接、认证和数据报回显…"));
      const probe = await api("vpn-profiles", {method:"POST",body:JSON.stringify(body)});
      if (run !== epoch) return;
      result.classList.toggle("bad", !probe.ok);
      const mismatch = /^VPN network mismatch; expected vpn-network=([0-9.]+\/\d+)$/.exec(probe.error || "");
      if (mismatch) {
        localText(result, () => t("VPN 子网不一致，请将 vpn-network 改为") + " " + mismatch[1]);
      } else {
        localText(result, () => vpnTestText(probe));
      }
      return;
    }
    if (action === "select") {
      const sync = async () => {
        const data = await api("vpn-profiles");
        if (run !== epoch) return false;
        renderVPNProfiles(data);
        if (!data.items.some(row => row.active && row.id === item.id)) return false;
        vpnAccountsView = null;
        $("vpn-account-password").value = "";
        await loadConfig();
        return run === epoch;
      };
      try {
        await api("vpn-profiles", {method:"POST",body:JSON.stringify(body)});
        if (run !== epoch) return;
        if (!await sync()) throw new Error(t("尚未确认 VPN 操作结果，请检查当前状态。"));
      } catch (error) {
        await reconcileVPN(run, error, sync);
      }
      if (run !== epoch) return;
      status(t("已切换服务器配置，请在实时概览查看连接状态。"));
      showVPNState(vpnControlHealth);
      return;
    }
    if (action !== "load") {
      added = await api("vpn-profiles", {method:"POST",body:JSON.stringify(body)});
      if (run !== epoch) return;
      if (action === "add" || action === "edit") clearProfileForm();
      if (applying) {
        vpnAccountsView = null;
        $("vpn-account-password").value = "";
        await loadConfig();
        if (run !== epoch) return;
      }
    }
    const data = await api("vpn-profiles");
    if (run !== epoch) return;
    renderVPNProfiles(data);
    if (wizard && wizard === vpnWizard && added?.id) {
      renderWizardProfiles(data,added.id);
      status(t("服务器已添加并选中，保存并应用后生效。"));
    } else if (action === "edit") status(t("VPN 服务器已更新。"));
    else if (!data.items.length) status(t("尚未添加 VPN 服务器。"));
    return true;
  } catch (error) {
    if (action === "select" && run === epoch) notice(() => errorText(error),true);
    if (run === epoch && testing) {
      result.classList.toggle("bad", true);
      localText(result, () => errorText(error));
    } else if (run === epoch) status(errorText(error),true);
  } finally {
    profileBusy = false;
    if (action === "select") {
      vpnOperationVersion++;
      if (run === epoch) renderVPNControls(vpnControlHealth);
    }
    if (wizard) wizard.busy = false;
    controls.forEach(control => control.disabled = false);
    if (wizard === vpnWizard && wizard) { wizard.updatePeer(); updateVPNWizardNavigation(); updateVPNWizardAddressTest(); }
    if (applying) { configSaving = false; setConfigBusy(serviceRestarting); }
  }
}
for (const id of ["profile-server","profile-ca","profile-peer-skip","profile-skip"]) {
  $(id).addEventListener("input", () => {
    if (id === "profile-server" || id === "profile-ca") $("profile-peer-skip").checked = false;
    updateProfileTLS();
  });
}
async function importProfileTrust(pin) {
  if (profileBusy || configSaving) return;
  const run = epoch, wizard = vpnWizard?.addingProfile ? vpnWizard : null;
  const controls = Array.from($(wizard ? "vpn-wizard" : "vpn-profiles").querySelectorAll("input,button,select")).filter(c => !c.disabled);
  profileBusy = true;
  if (wizard) wizard.busy = true;
  controls.forEach(c => c.disabled = true);
  $("profile-test-result").hidden = true;
  try {
    let path;
    if (pin) path = await confirmVPNCertificate($("profile-server").value.trim());
    else {
      const file = $("profile-ca-file").files[0];
      if (!file) return;
      if (file.size > 256 * 1024) throw new Error(t("文件过大"));
      const content = await file.text();
      if (run !== epoch) return;
      path = (await api("vpn-client-file", {method:"POST",body:JSON.stringify({kind:"ca",content})})).path;
    }
    if (!path || run !== epoch) return;
    $("profile-ca").value = path;
    $("profile-skip").checked = $("profile-peer-skip").checked = false;
    updateProfileTLS();
    if (wizard) $("vpn-wizard-result").hidden = true;
    else profileStatus("");
  } catch (error) {
    if (run === epoch) {
      if (wizard) vpnWizardResult(() => errorText(error),true);
      else profileStatus(errorText(error),true);
    }
  } finally {
    profileBusy = false;
    if (wizard) wizard.busy = false;
    controls.forEach(c => c.disabled = false);
    $("profile-ca-file").value = "";
  }
}
$("profile-pin").addEventListener("click", () => importProfileTrust(true));
$("profile-ca-file").addEventListener("change", () => importProfileTrust(false));
$("profile-form").addEventListener("input", () => { $("profile-test-result").hidden = true; });
$("profile-test").addEventListener("click", () => runVPNProfiles("test"));
$("profile-refresh").addEventListener("click", () => runVPNProfiles("load"));
$("profile-form").addEventListener("submit", event => {
  event.preventDefault();
  return runVPNProfiles(editingProfile ? "edit" : "add");
});
$("profile-file").addEventListener("change", async () => {
  const run = epoch, file = $("profile-file").files[0];
  const status = (text, bad) => vpnWizard?.addingProfile ? vpnWizardResult(() => text,bad) : profileStatus(text,bad);
  if (!file) return;
  $("profile-key").value = "";
  try {
    const key = file.size <= 1024 ? (await file.text()).trim() : "";
    if (run !== epoch || file !== $("profile-file").files[0]) return;
    if (!/^[0-9a-f]{64}$/i.test(key)) throw new Error(t("共享密钥必须是 64 个十六进制字符"));
    $("profile-key").value = key;
    status("");
  } catch (error) {
    if (run === epoch && file === $("profile-file").files[0]) status(errorText(error),true);
  }
});

function diagnosticPath(path) {
  return t(({direct:"P2P 直连", relay:"服务端中转", turn:"TURN 中继"})[path] || "未知");
}
function renderDiagnostic(data) {
  const samples = data.samples, times = samples.map(x => x.rtt_ms).filter(Number.isFinite);
  const avg = times.length ? (times.reduce((sum, ms) => sum + ms, 0) / times.length).toFixed(2) + " ms" : "—";
  const summary = $("diagnostic-summary"), rows = $("diagnostic-samples");
  summary.replaceChildren();
  rows.replaceChildren();
  for (const [label, value] of [
    ["回应次数", times.length + " / " + samples.length],
    ["平均往返延迟", avg],
    ["丢包率", Math.round(100 * (1 - times.length / samples.length)) + "%"],
    ["最近发送路径", () => diagnosticPath(samples.at(-1).path)],
  ]) {
    const box = document.createElement("div"), title = document.createElement("span"), number = document.createElement("strong");
    localText(title, () => t(label));
    localText(number, typeof value === "function" ? value : () => value);
    box.append(title, number);
    summary.append(box);
  }
  samples.forEach((sample, index) => {
    const row = document.createElement("tr");
    const cell = render => {
      const td = document.createElement("td");
      localText(td, render);
      row.append(td);
    };
    cell(() => String(index + 1));
    cell(() => diagnosticPath(sample.path));
    cell(() => sample.protocol?.toUpperCase() || "—");
    cell(() => Number.isFinite(sample.rtt_ms) ? sample.rtt_ms.toFixed(2) + " ms" : t("未回应"));
    cell(() => sample.path !== "relay" ? "—" : sample.hops?.join(" → ") || (data.gateway ? t("接入节点") + " " + data.gateway : t("无记录")));
    rows.append(row);
  });
  const peer = data.peer;
  localText($("diagnostic-tcp"), () => peer?.tcp_state ? [
    t("TCP 数据路径"), diagnosticPath(peer.tcp_state),
    peer.tcp_state !== "relay" && peer.data_transport ? peer.data_transport.toUpperCase() : "",
  ].filter(Boolean).join(" · ") : "");
  localText($("diagnostic-status"), () => [
    data.source + " → " + data.target,
    times.length ? t("目标可达") : t("未收到 ICMP 回应"),
  ].join(" · "));
  $("diagnostic-result").hidden = false;
}
let diagnosticVersion = 0;
function clearDiagnostic() {
  diagnosticVersion++;
  $("diagnostic-result").hidden = true;
  localText($("diagnostic-status"), () => "");
}
$("diagnostic-ip").addEventListener("input", clearDiagnostic);
$("diagnostic-form").addEventListener("submit", async event => {
  event.preventDefault();
  const button = $("diagnostic-start"), input = $("diagnostic-ip");
  if (button.disabled) return;
  clearDiagnostic();
  const run = epoch, version = diagnosticVersion;
  button.disabled = input.disabled = true;
  localText($("diagnostic-status"), () => t("正在探测，请稍候…"));
  try {
    const data = await api("vpn-diagnose", {method:"POST", body:JSON.stringify({target:input.value.trim()})});
    if (run === epoch && version === diagnosticVersion) renderDiagnostic(data);
  } catch (error) {
    if (run === epoch && version === diagnosticVersion) localText($("diagnostic-status"), () => errorText(error));
  } finally {
    button.disabled = input.disabled = false;
  }
});

let onlinePage = 1, onlineRequest = 0, onlineTimer, onlineClosing = false, onlineRowsKey = "";

function stopOnlineClients() {
  clearTimeout(onlineTimer);
  onlineRequest++;
  onlinePage = 1;
  onlineRowsKey = "";
  $("online-query").value = "";
  $("online-rows").replaceChildren();
  for (const id of ["online-count","online-page","online-empty","online-error","online-result"]) localText($(id), () => "");
}

function renderOnlineClients(data) {
  onlinePage = data.page;
  localText($("online-count"), () => t("本节点在线") + " " + data.total +
    ($("online-query").value.trim() ? " · " + t("匹配") + " " + data.matched : ""));
  localText($("online-page"), () => data.page + " / " + data.pages);
  $("online-prev").disabled = data.page <= 1;
  $("online-next").disabled = data.page >= data.pages;
  $("online-empty").hidden = !!data.matched;
  localText($("online-empty"), () => t(data.total ? "没有匹配的客户端" : "本节点暂无在线客户端"));
  // Keep focus on the selected row when polling returns unchanged sessions.
  const key = JSON.stringify(data.items);
  if (key === onlineRowsKey) return;
  onlineRowsKey = key;
  const body = $("online-rows");
  body.replaceChildren();
  for (const item of data.items || []) {
    const row = document.createElement("tr");
    for (const render of [() => item.username || t("仅共享密钥"), () => item.vpn_ip,
      () => item.remote, () => item.transport.toUpperCase(),
      () => new Date(item.connected_at).toLocaleString(sgateI18n.language(), {hour12:false})]) {
      const cell = document.createElement("td");
      localText(cell, render);
      row.append(cell);
    }
    const action = document.createElement("td"), button = document.createElement("button");
    button.type = "button";
    button.className = "secondary online-disconnect";
    localText(button, () => t("断开连接"));
    button.addEventListener("click", () => disconnectOnlineClient(item, button));
    action.append(button);
    row.append(action);
    body.append(row);
  }
}

async function loadOnlineClients(page = onlinePage) {
  clearTimeout(onlineTimer);
  if (onlineClosing || $("vpn-online").hidden || !state.authenticated || state.role !== "server") return;
  const request = ++onlineRequest;
  const query = $("online-query").value.trim();
  try {
    const data = await api("vpn-online?page=" + page + "&q=" + encodeURIComponent(query));
    if (request !== onlineRequest) return;
    localText($("online-error"), () => "");
    renderOnlineClients(data);
  } catch (error) {
    if (request === onlineRequest) localText($("online-error"), () => errorText(error));
  } finally {
    if (request === onlineRequest) onlineTimer = setTimeout(() => loadOnlineClients(), 5000);
  }
}

async function disconnectOnlineClient(item, button) {
  if (onlineClosing || !window.confirm([t("确认断开此连接？"), (item.username || t("仅共享密钥")) +
    " · " + item.vpn_ip, t("仅断开当前会话，客户端可能自动重连。")].join("\n"))) return;
  const run = epoch;
  onlineClosing = button.disabled = true;
  clearTimeout(onlineTimer);
  onlineRequest++;
  try {
    await api("vpn-online", {method:"POST", body:JSON.stringify({id:item.id})});
    if (run === epoch && !$("vpn-online").hidden)
      localText($("online-result"), () => item.vpn_ip + " · " + t("原连接已断开，客户端可能自动重连。"));
  } catch (error) {
    if (run === epoch && !$("vpn-online").hidden) localText($("online-result"), () => errorText(error));
  } finally {
    onlineClosing = button.disabled = false;
    if (!$("vpn-online").hidden) await loadOnlineClients();
  }
}

$("online-query").addEventListener("input", () => {
  onlineRequest++;
  onlinePage = 1;
  clearTimeout(onlineTimer);
  onlineTimer = setTimeout(() => loadOnlineClients(1), 250);
});
$("online-refresh").addEventListener("click", () => loadOnlineClients());
$("online-prev").addEventListener("click", () => loadOnlineClients(onlinePage - 1));
$("online-next").addEventListener("click", () => loadOnlineClients(onlinePage + 1));

function showAdminTab(tab, section = "") {
  if (tab === "vpn-accounts" && state.role === "client") tab = "vpn-profiles";
  if (tab !== "vpn-online" && !$("vpn-online").hidden) stopOnlineClients();
  if (tab === "vpn-profiles") $("vpn-profiles").append($("profile-form"));
  if (tab !== "vpn-profiles" || vpnWizard?.addingProfile) clearProfileForm();
  if (tab !== "vpn-wizard" && vpnWizard?.addingProfile) vpnWizard.addingProfile = false;
  if (tab !== "vpn-wizard") setVPNWizardPasswordVisible(false);
  if (tab !== "vpn-accounts") hideVPNAccountPasswords();
  document.querySelectorAll("[data-tab]").forEach(button => {
    const selected = !button.hidden && !button.closest?.("[hidden]") &&
      button.dataset.tab === tab && (button.dataset.configSection || "") === section;
    button.classList.toggle("selected", selected);
    if (selected) {
      const group = button.closest?.(".nav-group");
      if (group) group.open = true;
    }
  });
  document.querySelectorAll(".tab").forEach(panel => { panel.hidden = panel.id !== tab; });
  if (tab === "vpn-online") loadOnlineClients();
  localText($("page-title"), () => t({
    overview: "实时概览",
    configuration: configSections[section] || "代理配置",
    account: "账号与会话",
    "tunnel-accounts": "客户端账号",
    "vpn-diagnostics": "网络诊断",
    "vpn-profiles": "VPN 服务器",
    "vpn-online": "在线客户端",
    "vpn-accounts": "VPN 账号",
    "vpn-certificates": "证书管理",
    "vpn-wizard": "VPN 配置向导",
  }[tab]));
  if (tab === "configuration" && configRole) {
    activeConfigSection = section;
    updateConfigSections(true);
  }
}
function revealConfigSection(section) {
  if (configRole && section && (section !== activeConfigSection || $("configuration").hidden)) {
    showAdminTab("configuration", section);
  }
}
document.querySelectorAll("[data-tab]").forEach(button => button.addEventListener("click", () => {
  const tab = button.dataset.tab;
  showAdminTab(tab, button.dataset.configSection);
  if (tab === "tunnel-accounts") loadTunnelAccounts().catch(e => notice(() => errorText(e), true));
  if (tab === "vpn-profiles") runVPNProfiles("load");
  if (tab === "vpn-accounts") runVPNAccountAction("load");
  if (tab === "vpn-certificates") loadCertificateManager();
  if (tab === "vpn-wizard") openVPNWizard();
  drawChart();
}));
$("reload-config").addEventListener("click", () =>
  loadConfig().catch((e) => notice(() => errorText(e), true)),
);
// 以服务端实际应用结果提示，不根据点击的按钮猜测是否发生重启。
function configSaveMessage(result, key = t("配置")) {
  if(result.live_deferred?.length)return key+t("已保存，暂未在线生效，请完成配置后应用。");
  if (result.applied) return key + t("已应用，业务代理已重启。管理登录继续有效。");
  if(result.live_applied?.includes("vpn-server") && !result.runtime?.cli_overrides?.includes("vpn-server")){
    return key+t(result.runtime?.vpn?.state==="stopped" || !result.runtime?.vpn?.enabled
      ? "已保存，VPN 服务端地址将在下次启动 VPN 时使用。"
      : "已保存，已发起 VPN 服务端切换和重新连接，原业务连接会断开；请查看实时概览确认连接结果。")+
      (result.requires_restart?t("其他配置仍待应用或重启。"):"");
  }
  if (result.live_applied?.length) {
    const overrides = result.runtime?.cli_overrides || [];
    const covered = result.live_applied.filter((name) => overrides.includes(name));
    return (
      key +
      t("已保存，在线参数已更新，无需重启代理。") +
      (covered.length ? t("命令行覆盖项仍使用启动值：") + covered.join(t("、")) + t("。") : "") +
      (result.requires_restart ? t("其他配置仍待应用或重启。") : "")
    );
  }
  return key + t("已校验并保存，尚未重启代理。");
}
function finishVPNRestart(tracking, message, failed) {
  if (vpnRestartTracking !== tracking) return;
  clearTimeout(tracking.timer);
  vpnRestartTracking = null;
  if (failed) for (const key of tracking.fields) vpnRestartFields.add(key);
  updateVPNRestartButtons();
  localText($("pending-label"), () => (Object.keys(configEdits()).length ? t("有未保存修改 · ") : "") +
    (failed ? t("VPN 重启结果待确认或失败") : tracking.requiresRestart ? t("其他配置仍待应用或重启。") : t("已保存项已生效")));
  notice(message, failed);
}

function observeVPNRestart(vpn) {
  const tracking = vpnRestartTracking;
  if (!tracking || !vpn || (tracking.generation && vpn.generation !== tracking.generation)) return;
  if (vpn.last_error) tracking.lastError = vpn.last_error;
  if (vpn.state === "failed") {
    finishVPNRestart(tracking, () => t("VPN 重启失败") + (vpn.last_error ? " · " + vpn.last_error : ""), true);
  } else if (vpn.state === "disabled" || vpn.enabled === false) {
    finishVPNRestart(tracking, () => t("VPN 已关闭，已保存配置已应用，未启动隧道。"), false);
  } else if (vpn.state === "stopped") {
    finishVPNRestart(tracking, () => t("VPN 配置已应用，请手动启动 VPN。"), false);
  } else if (vpn.state === "connected" || vpn.state === "listening") {
    finishVPNRestart(tracking, () => t(vpn.state === "connected" ? "VPN 重启成功，客户端已连接。" : "VPN 重启成功，服务端已开始监听。"), false);
  }
}

async function restartSavedVPN(key){
  if (configSaving || serviceRestarting || !vpnRestartFields.has(key) || vpnRestartTracking) return;
  const fields = vpnRestartFields;
  if (fields.size > 1) {
    const list = Array.from(fields, field => "• " + field).join("\n");
    const message = t("本次重启 VPN 将一起应用以下已保存的配置项。") + "\n\n" + list +
      "\n\n" + t("现有 VPN 连接会断开。确认重启？");
    if (!window.confirm(message)) return;
  }
  const run = epoch;
  configSaving=true;setConfigBusy(true);
  notice(()=>t("正在应用已保存的 VPN 配置并重启隧道…"));
  try{
    const result=await api("vpn-restart",{method:"POST",body:JSON.stringify({revision})});
    if (run !== epoch) return;
    updateVPNRestartPending(result);
    if(result.runtime)renderRuntime(result.runtime);
    const vpn = result.runtime?.vpn;
    const tracking = {fields, generation:vpn?.generation, requiresRestart:result.requires_restart};
    vpnRestartTracking = tracking;
    observeVPNRestart(vpn);
    if (vpnRestartTracking === tracking) {
      notice(() => t("正在确认 VPN 重启结果…"));
      tracking.timer = setTimeout(() => {
        if (vpnRestartTracking !== tracking) return;
        notice(() => t("VPN 重启后尚未确认就绪，请查看实时概览。") +
          (tracking.lastError ? " · " + tracking.lastError : ""), true);
      }, 30000);
    }
  }catch(error){if (run === epoch) showConfigSaveError(error)}
  finally{configSaving=false;setConfigBusy(serviceRestarting)}
}
async function saveConfig(apply) {
  if (serviceRestarting || configSaving) return;
  if (configInputs.some(entry => entry.readOnly && entry.dirty)) {
    notice(() => t("代理映射仍有未保存的修改。请恢复启用代理的模式并先保存映射。"), true);
    return;
  }
  if (!validateConfigForm(null, true, apply)) return;
  if (!$("config-form").reportValidity()) return;
  const fields = configEdits();
  configSaving = true;
  setConfigBusy(true);
  try {
    const result = await api("config", {
      method: "PUT",
      body: JSON.stringify(configPayload(fields, apply)),
    });
    if (result.service_restart_required) await restartSavedMappings(result);
    await loadConfig();
    if (!result.service_restart_required) notice(() => configSaveMessage(result));
  } catch (e) {
    showConfigSaveError(e);
  } finally {
    configSaving = false;
    setConfigBusy(serviceRestarting);
  }
}
$("config-form").addEventListener("submit", (event) => {
  event.preventDefault();
  saveConfig(false);
});
$("save-config").addEventListener("click", () => saveConfig(false));
$("apply-config").addEventListener("click", () => saveConfig(true));
$("restart-service").addEventListener("click", restartService);

// A saved managed port change needs master_ctl, because the parent still owns
// inherited sockets. Wait for a new running PID; do not discard other drafts.
async function restartSavedMappings(result) {
  const oldPID = result.runtime?.pid || servicePID;
  if (!oldPID) throw new Error(t("无法确定服务进程，配置已保存，请刷新后重试重启"));
  serviceRestarting = true;
  setConfigBusy(true);
  notice(() => state.role === "server"
    ? t("反向映射已保存，正在调用服务端停止和启动脚本，等待监听端口恢复…")
    : t("映射已保存，正在调用客户端停止和启动脚本，等待监听端口恢复…"));
  try {
    try {
      await api("restart-service", {method: "POST", body: JSON.stringify({expected_pid: oldPID})});
    } catch (error) { if (error.status) throw error; }
    const config = await waitForServiceRestart(oldPID, result.runtime?.pending_listeners || []);
    revision = config.revision || revision;
    if (config.runtime) renderRuntime(config.runtime);
    localText($("pending-label"), () => (Object.keys(configEdits()).length ? t("有未保存修改 · ") : "") + t("已保存项已生效"));
    notice(() => state.role === "server"
      ? t("反向映射已生效，服务端已通过停止和启动脚本重启，监听端口已核对。其他未保存修改已保留。")
      : t("映射已生效，客户端已通过停止和启动脚本重启，监听端口已核对，登录会话继续有效。其他未保存修改已保留。"));
  } finally {
    serviceRestarting = false;
    setConfigBusy(configSaving);
  }
}

async function restartService() {
  if (serviceRestarting || configSaving || !servicePID) return;
  const oldPID = servicePID;
  const expectedListeners = servicePendingListeners;
  const buttons = [$("restart-service"), $("save-config"), $("apply-config")];
  serviceRestarting = true;
  buttons.forEach((button) => (button.disabled = true));
  notice(() => t("正在请求 acl_master 重启服务，等待管理连接恢复…"));
  try {
    try {
      await api("restart-service", {
        method: "POST",
        body: JSON.stringify({ expected_pid: oldPID }),
      });
    } catch (error) {
      // 整进程替换可能早于 HTTP 响应；明确的 HTTP 拒绝则直接显示原因。
      if (error.status) throw error;
    }
    await waitForServiceRestart(oldPID, expectedListeners);
    await refreshAuth();
    if (state.authenticated) notice(() => t("服务已由 acl_master 重启，登录会话继续有效。"));
  } catch (error) {
    notice(() => errorText(error), true);
  } finally {
    serviceRestarting = false;
    buttons.forEach((button) => (button.disabled = false));
  }
}

// Wildcard framework listeners may expand to multiple interface addresses.
function restartListenersReady(expected, actual) {
  const endpoint = (value) => {
    const at = value.lastIndexOf(":");
    return { host: value.slice(0, at).replace(/^\[|\]$/g, ""), port: value.slice(at + 1) };
  };
  const wanted = expected.map(endpoint), bound = (actual || []).map(endpoint);
  const matches = (w, b) => w.port === b.port && (
    w.host === b.host || ["", "0.0.0.0", "::"].includes(w.host) ||
    (w.host === "localhost" && (b.host === "::1" || b.host.startsWith("127.")))
  );
  return wanted.every(w => bound.some(b => matches(w, b))) &&
    bound.every(b => wanted.some(w => w.port === b.port));
}
async function waitForServiceRestart(oldPID, expectedListeners = []) {
  const deadline = Date.now() + 90000;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 1000));
    let runtime, config;
    try {
      config = await api("config");
      runtime = config.runtime || {};
    } catch (error) {
      if (error.status || !state.authenticated) throw error;
      // HTTP 监听重建期间继续轮询；只有新 PID 就绪才报告完成。
      continue;
    }
    if (runtime.pid && runtime.pid !== oldPID && runtime.running) {
      if (expectedListeners.length && !restartListenersReady(expectedListeners, runtime.listeners))
        throw new Error(t("服务已重启，但监听端口与已保存映射不一致，请检查启动脚本和 master_service。"));
      return config;
    }
    if (!runtime.service_restart_pending && runtime.last_error) {
      throw new Error(runtime.last_error);
    }
  }
  throw new Error(
    t("等待服务恢复超时，请检查 acl_master 日志；若管理地址或证书已更改，请打开新地址。"),
  );
}
$("account-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if ($("account-password").value !== $("account-confirm").value) {
    notice(() => t("两次输入的新密码不一致"), true);
    return;
  }
  const b = e.submitter;
  b.disabled = true;
  try {
    await api("account", {
      method: "PUT",
      body: JSON.stringify({
        username: $("account-user").value,
        password: $("account-password").value,
        current_password: $("account-current").value,
      }),
    });
    e.target.reset();
    await refreshAuth();
  } catch (e) {
    notice(() => errorText(e), true);
  } finally {
    b.disabled = false;
  }
});
window.addEventListener("resize", () => {
  chartPointer = null;
  drawChart();
});
sgateI18n.init(() => {
  validateAllReverseMappings(false);
  validateConfigForm(null, false);
  drawChart();
});
refreshAuth().catch((e) => {
  localText($("auth-title"), () => t("无法连接管理服务"));
  localText($("auth-help"), () => errorText(e));
});


// Each account owns its mapping draft; unrelated saves must not discard it.
function reverseMappingsDirty(row) {
  return JSON.stringify(row.reverse.read()) !== JSON.stringify(row.originalMappings);
}
function reverseMappingAddressError(value, listen) {
  if (!value) return t("请填写地址和端口");
  if (/\s/.test(value)) return t("地址不能包含空白字符");
  try { configAddress(value); } catch (error) { return error.message; }
  if (listen) {
    const match = /^(?:\[([^\]]+)\]|(\d+\.\d+\.\d+\.\d+)):(\d+)$/.exec(value);
    if (!match || String(Number(match[3])) !== match[3]) return t("监听地址须为明确的 IP 和 1～65535 的端口");
    if (match[2] && match[2].split(".").some((part) => String(Number(part)) !== part)) return t("监听地址须为明确的 IP 和 1～65535 的端口");
    if (match[1] && new URL("http://[" + match[1] + "]").hostname !== "[" + match[1] + "]") return t("请使用规范的 IPv6 监听地址，例如 [::1]:10022");
  }
  return "";
}
function reverseTunnelPortConflict(value) {
  const port = value.slice(value.lastIndexOf(":") + 1);
  const configured = configInputs.find(item => item.key === "listen");
  const listeners = [...serverTunnelListeners, configured?.original || ""];
  return listeners.flatMap(raw => raw.split(/[,;\s]+/)).some(address => {
    const normalized = address.replaceAll("|", ":");
    return Number(normalized.slice(normalized.lastIndexOf(":") + 1)) === Number(port);
  });
}
function validateReverseMappings(editor, username, show) {
  if (!editor) return true;
  const seen = new Set(tunnelAccountRows.filter((row) => row.username !== username)
    .flatMap((row) => row.originalMappings.map((mapping) => mapping.listen)));
  let valid = true;
  for (const row of editor.rows) {
    for (const key of ["listen", "target"]) {
      let error = reverseMappingAddressError(row[key].value, key === "listen");
      if (key === "listen" && !error) {
        if (reverseTunnelPortConflict(row.listen.value)) error = t("反向代理监听端口不能与 WebSocket 隧道服务端口相同");
        else if (seen.has(row.listen.value)) error = t("监听地址已被其他映射使用");
        seen.add(row.listen.value);
      }
      row[key].setCustomValidity(error);
      row.errors[key].hidden = !error || (!show && !row[key].value);
      localText(row.errors[key], () => reverseMappingAddressError(row[key].value, key === "listen") || (error ? (reverseTunnelPortConflict(row.listen.value) ? t("反向代理监听端口不能与 WebSocket 隧道服务端口相同") : t("监听地址已被其他映射使用")) : ""));
      if (error) {
        valid = false;
        if (show && !editor.firstInvalid) editor.firstInvalid = row[key];
      }
    }
    for (const key of ["tlsCert","tlsKey"]) {
      if (!row[key]) continue;
      let error="";
      if (row.listenTLS.checked && !row.reuseCert.checked) {
        if (!row[key].value) error=t("开启独立 SSL/TLS 证书时，必须填写证书和私钥路径");
        else if (row[key].value.trim() !== row[key].value || /[\r\n\x00]/.test(row[key].value)) error=t("证书路径不能包含首尾空白、换行或空字符");
      }
      row[key].setCustomValidity(error);row.errors[key].hidden=!error;
      localText(row.errors[key],()=>error);
      if (error) {valid=false;if(show && !editor.firstInvalid)editor.firstInvalid=row[key]}
    }
  }
  return valid;
}
function validateAllReverseMappings(show) {
  validateReverseMappings(tunnelAccountCreateMappings, "", show);
  for (const row of tunnelAccountRows) validateReverseMappings(row.reverse, row.username, show);
}
function createReverseMappingsEditor(values, changed) {
  const element = document.createElement("div");
  element.className = "reverse-editor";
  const header = document.createElement("div");
  header.className = "reverse-editor-heading";
  const title = document.createElement("strong");
  localText(title, () => t("反向代理端口映射"));
  const count = document.createElement("span");
  count.className = "muted";
  const addButton = document.createElement("button");
  addButton.type = "button";
  addButton.className = "secondary";
  localText(addButton, () => t("＋ 添加反向映射"));
  header.append(title, count, addButton);
  const help = document.createElement("p");
  help.className = "muted reverse-help";
  localText(help, () => t("服务端监听接入端口，通过该账号的客户端访问目标地址。目标可为客户端回环、局域网 IP 或主机名。"));
  const list = document.createElement("div");
  const empty = document.createElement("p");
  empty.className = "muted reverse-empty";
  localText(empty, () => t("尚未配置反向映射。保存时同步框架监听；托管模式端口变化会自动停止并启动服务端，中断当前业务连接。"));
  element.append(header, help, list, empty);
  const editor = {element, rows:[], addButton, busy:false};
  editor.read = () => editor.rows.map((row) => ({
    listen:row.listen.value, target:row.target.value,
    ...(row.listenTLS.checked ? {listen_tls:true, ...(!row.reuseCert.checked ? {listen_tls_cert:row.tlsCert.value,listen_tls_key:row.tlsKey.value} : {})} : {}),
    ...(row.targetTLS.checked ? {target_tls:true} : {})
  }));
  editor.setBusy = (busy) => {
    editor.busy = busy;
    addButton.disabled = busy || editor.rows.length >= 256;
    for (const row of editor.rows) {
      row.listen.disabled = row.target.disabled = row.removeButton.disabled = busy;
      row.updateTLS();
    }
  };
  const refresh = () => {
    list.replaceChildren();
    list.append(...editor.rows.map((row) => row.element));
    empty.hidden = editor.rows.length !== 0;
    localText(count, () => t("映射数量：") + editor.rows.length + " / 256");
    editor.setBusy(editor.busy);
  };
  editor.add = (value = {listen:"", target:""}) => {
    if (editor.busy) return;
    if (editor.rows.length >= 256) { notice(() => t("每个账号最多配置 256 个反向映射"), true); return; }
    const item = document.createElement("div");
    item.className = "reverse-mapping";
    const row = {element:item, errors:{}};
    for (const [key, text, placeholder] of [["listen", "服务端监听地址", "127.0.0.1:10022"], ["target", "客户端目标地址", "127.0.0.1:22"]]) {
      const label = document.createElement("label");
      const caption = document.createElement("span");
      localText(caption, () => t(text));
      const input = document.createElement("input");
      input.type = "text";
      input.autocomplete = "off";
      input.spellcheck = false;
      input.maxLength = key === "listen" ? 64 : 260;
      input.value = value[key] || "";
      input.placeholder = placeholder;
      localAttr(input, "aria-label", () => t(text));
      input.addEventListener("input", () => changed());
      const error = document.createElement("small");
      error.className = "config-error";
      error.hidden = true;
      row[key] = input;
      row.errors[key] = error;
      label.append(caption, input, error);
      const group = document.createElement("div");
      group.className = "reverse-address-group";
      group.append(label);
      row[key + "Group"] = group;
      item.append(group);
    }
    const checkbox = (parent, key, text, checked) => {
      const label = document.createElement("label");
      label.className = "reverse-tls-checkbox";
      const input = document.createElement("input"); input.type = "checkbox"; input.checked = checked;
      const caption = document.createElement("span"); localText(caption, () => t(text));
      localAttr(input, "aria-label", () => t(text));
      input.addEventListener("change", () => {row.updateTLS();changed()});
      label.append(input,caption); parent.append(label); row[key]=input;
      return label;
    };
    checkbox(row.listenGroup,"listenTLS","服务端监听启用 SSL/TLS",value.listen_tls === true);
    const certOptions = document.createElement("div"); certOptions.className="reverse-tls-certificates";
    row.listenGroup.append(certOptions);
    checkbox(certOptions,"reuseCert","复用隧道监听证书",!value.listen_tls_cert && !value.listen_tls_key);
    const customCertificates = document.createElement("div"); certOptions.append(customCertificates);
    for (const [key, field, text] of [["tlsCert","listen_tls_cert","独立证书路径"],["tlsKey","listen_tls_key","独立私钥路径"]]) {
      const label=document.createElement("label"), caption=document.createElement("span"), input=document.createElement("input"), error=document.createElement("small");
      localText(caption,()=>t(text)); input.type="text"; input.autocomplete="off"; input.spellcheck=false; input.maxLength=4096;
      input.value=value[field] || ""; input.placeholder=key === "tlsCert" ? "/path/server-cert.pem" : "/path/server-key.pem";
      localAttr(input,"aria-label",()=>t(text)); input.addEventListener("input",()=>changed());
      error.className="config-error"; error.hidden=true;
      row[key]=input;row.errors[key]=error;label.append(caption,input,error);customCertificates.append(label);
    }
    checkbox(row.targetGroup,"targetTLS","客户端目标启用 SSL/TLS",value.target_tls === true);
    const tlsHelp=document.createElement("small");tlsHelp.className="muted";
    localText(tlsHelp,()=>t("目标 TLS 校验证书链和地址主机名；自签名服务须由客户端 tls-ca 信任。"));row.targetGroup.append(tlsHelp);
    row.updateTLS=()=>{
      row.listenTLS.disabled=row.targetTLS.disabled=editor.busy;
      certOptions.hidden=!row.listenTLS.checked;
      row.reuseCert.disabled=editor.busy || !row.listenTLS.checked;
      customCertificates.hidden=row.reuseCert.checked;
      row.tlsCert.disabled=row.tlsKey.disabled=editor.busy || !row.listenTLS.checked || row.reuseCert.checked;
    };
    row.updateTLS();
    const removeButton = document.createElement("button");
    removeButton.type = "button";
    removeButton.className = "secondary";
    localText(removeButton, () => t("移除此映射"));
    removeButton.addEventListener("click", () => {
      if (editor.busy) return;
      editor.rows.splice(editor.rows.indexOf(row), 1);
      refresh();
      changed();
    });
    row.removeButton = removeButton;
    item.append(removeButton);
    editor.rows.push(row);
    refresh();
    return row;
  };
  for (const value of values) editor.add(value);
  refresh();
  addButton.addEventListener("click", () => {
    const row = editor.add();
    if (row) { row.listen.focus(); changed(); }
  });
  return editor;
}
function saveTunnelAccountRow(row) {
  row.reverse.firstInvalid = null;
  if (!validateReverseMappings(row.reverse, row.username, true)) {
    row.reverse.firstInvalid.focus();
    notice(() => t("请检查反向映射的监听地址和目标地址"), true);
    return;
  }
  return saveTunnelAccount({action:"update",username:row.username,password:row.password.value,disabled:!row.enabled.checked,
    ...(reverseMappingsDirty(row) ? {reverse_mappings:row.reverse.read()} : {})});
}

// Account JSON stays on the server. List responses contain no password values.
function tunnelAccountDirty(row) {
  return row.password.value !== "" || row.enabled.checked !== !row.originalDisabled || reverseMappingsDirty(row);
}
function setTunnelAccountsBusy(busy) {
  tunnelAccountsBusy = busy;
  for (const row of tunnelAccountRows) {
    row.password.disabled = row.enabled.disabled = row.deleteButton.disabled = busy;
    row.saveButton.disabled = busy || !tunnelAccountDirty(row);
    row.reverse.setBusy(busy);
  }
  if (tunnelAccountCreateMappings) tunnelAccountCreateMappings.setBusy(busy);
  for (const id of ["tunnel-account-name", "tunnel-account-secret"]) $(id).disabled = busy;
  $("tunnel-account-add").disabled = busy || !tunnelAccountsCanCreate;
  $("tunnel-accounts-reload").disabled = busy || !tunnelAccountsEnabled;
  $("tunnel-accounts-refresh").disabled = busy;
}
function renderTunnelAccounts(data, savedName) {
  const drafts = new Map(tunnelAccountRows.filter((row) => row.username !== savedName && tunnelAccountDirty(row))
    .map((row) => [row.username, {password:row.password.value,
      enabled:row.enabled.checked !== !row.originalDisabled ? row.enabled.checked : undefined,
      mappings:reverseMappingsDirty(row) ? row.reverse.read() : undefined}]));
  if (!tunnelAccountCreateMappings) {
    tunnelAccountCreateMappings = createReverseMappingsEditor([], () => validateReverseMappings(tunnelAccountCreateMappings, "", false));
    $("tunnel-account-create-mappings").append(tunnelAccountCreateMappings.element);
  }
  tunnelAccountsRevision = data.revision || "";
  tunnelAccountsEnabled = !!data.enabled;
  tunnelAccountsCanCreate = !!data.enabled || !!data.can_create;
  localText($("tunnel-account-add"), () => data.enabled ? t("新增客户端账号") : t("新增并启用多账号"));
  localText($("tunnel-accounts-path"), () => data.path || "");
  localText($("tunnel-accounts-help"), () => data.enabled
    ? t("账号数量：") + (data.accounts || []).length + (data.pending ? t(" · 文件有未应用修改，请点击应用账号文件。") : "")
    : data.setup_message ? t(data.setup_message)
      : data.can_create ? t("首次新增会自动创建账号 JSON、同步 accounts-file 并启用多账号；旧单密码隧道会断开，客户端需配置用户名。")
      : t("无法初始化账号，请刷新列表并检查服务端是否已更新。"));
  $("tunnel-account-list").replaceChildren();
  tunnelAccountRows = [];
  for (const account of data.accounts || []) {
    const element = document.createElement("div");
    element.className = "tunnel-account-row";
    const name = document.createElement("strong");
    name.textContent = account.username;
    const password = document.createElement("input");
    password.type = "password";
    password.autocomplete = "new-password";
    password.maxLength = 1024;
    localAttr(password, "placeholder", () => t("留空保留原密码"));
    localAttr(password, "aria-label", () => t("修改客户端密码：") + account.username);
    const enabled = document.createElement("input");
    enabled.type = "checkbox";
    enabled.checked = !account.disabled;
    const label = document.createElement("label");
    const labelText = document.createElement("span");
    localText(labelText, () => t("启用"));
    label.append(enabled, labelText);
    const saveButton = document.createElement("button");
    saveButton.type = "button";
    saveButton.className = "secondary";
    localText(saveButton, () => t("保存"));
    const deleteButton = document.createElement("button");
    deleteButton.type = "button";
    deleteButton.className = "secondary";
    localText(deleteButton, () => t("删除"));
    const row = {username:account.username, password, enabled, originalDisabled:account.disabled, saveButton, deleteButton,
      originalMappings:(account.reverse_mappings || []).map((mapping) => ({...mapping}))};
    const draft = drafts.get(account.username);
    if (draft) { password.value = draft.password; if (draft.enabled !== undefined) enabled.checked = draft.enabled; }
    const changed = () => {
      saveButton.disabled = tunnelAccountsBusy || !tunnelAccountDirty(row);
      validateReverseMappings(row.reverse, row.username, false);
    };
    row.reverse = createReverseMappingsEditor(draft?.mappings || row.originalMappings, changed);
    password.addEventListener("input", changed);
    enabled.addEventListener("change", changed);
    saveButton.addEventListener("click", () => saveTunnelAccountRow(row));
    deleteButton.addEventListener("click", () => {
      if (!row.confirmDelete) {
        row.confirmDelete = true;
        localText(deleteButton, () => t("再次点击确认删除"));
      } else saveTunnelAccount({action:"delete",username:row.username});
    });
    element.append(name, password, label, saveButton, deleteButton, row.reverse.element);
    $("tunnel-account-list").append(element);
    tunnelAccountRows.push(row);
  }
  setTunnelAccountsBusy(tunnelAccountsBusy);
  validateAllReverseMappings(false);
}
async function loadTunnelAccounts() {
  if (tunnelAccountsBusy || state.role !== "server") return;
  const run = epoch;
  const load = ++tunnelAccountsLoad;
  const data = await api("tunnel-accounts");
  if (load === tunnelAccountsLoad && run === epoch && state.authenticated) renderTunnelAccounts(data);
}
async function saveTunnelAccount(change) {
  if (tunnelAccountsBusy || serviceRestarting || configSaving || state.role !== "server" || !state.authenticated) return;
  if (change.password && configByteLength(change.password) > 1024) {
    notice(() => t("密码不能超过 1024 个 UTF-8 字节"), true); return;
  }
  const run = epoch;
  tunnelAccountsLoad++;
  setTunnelAccountsBusy(true);
  try {
    const data = await api("tunnel-accounts", {method:"PUT",body:JSON.stringify({...change,revision:tunnelAccountsRevision})});
    if (run !== epoch || !state.authenticated) return;
    renderTunnelAccounts(data, change.username);
    if (data.config_changed || data.listeners_changed) {
      revision = data.config_revision || revision;
      const entry = configInputs.find((item) => item.key === "accounts-file");
      if (entry && data.config_changed) {
        if (!entry.dirty) entry.input.value = data.path;
        entry.original = data.path;
        entry.dirty = entry.input.value !== entry.original;
        updateConfigSaveButton(entry);
      }
      localText($("pending-label"), () => Object.keys(configEdits()).length ? t("有未保存修改")
        : data.requires_restart ? t("已保存 · 待应用") : t("配置文件已同步"));
    }
    for (const [key, saved] of Object.entries(data.synced_fields || {})) {
      const linked = configInputs.find(item => item.key === key);
      if (!linked || linked.secret || linked.kind === "proxies") continue;
      if (!linked.dirty) linked.input.value = saved;
      linked.original = saved;
      linked.dirty = linked.input.value !== saved;
      updateConfigSaveButton(linked);
    }
    if (data.runtime) renderRuntime(data.runtime);
    if (change.action === "create") {
      $("tunnel-account-name").value = $("tunnel-account-secret").value = "";
      tunnelAccountCreateMappings = null;
      $("tunnel-account-create-mappings").replaceChildren();
      tunnelAccountCreateMappings = createReverseMappingsEditor([], () => validateReverseMappings(tunnelAccountCreateMappings, "", false));
      $("tunnel-account-create-mappings").append(tunnelAccountCreateMappings.element);
    }
    if (data.service_restart_required) await restartSavedMappings(data);
    else notice(() => t("客户端账号已保存并立即生效"));
  } catch (error) {
    if (run === epoch && state.authenticated) notice(() => errorText(error), true);
  } finally {
    setTunnelAccountsBusy(false);
  }
}
$("tunnel-accounts-refresh").addEventListener("click", () => loadTunnelAccounts().catch((error) => notice(() => errorText(error), true)));
$("tunnel-accounts-reload").addEventListener("click", () => saveTunnelAccount({action:"reload"}));
$("tunnel-account-create").addEventListener("submit", (event) => {
  event.preventDefault();
  const username = $("tunnel-account-name").value;
  const password = $("tunnel-account-secret").value;
  const error = configValueError("username",username,{type:"username",required:true},{});
  if (error || !password) { notice(() => error || t("不能为空"), true); return; }
  if (tunnelAccountCreateMappings) {
    tunnelAccountCreateMappings.firstInvalid = null;
    if (!validateReverseMappings(tunnelAccountCreateMappings, "", true)) {
      tunnelAccountCreateMappings.firstInvalid.focus();
      notice(() => t("请检查反向映射的监听地址和目标地址"), true);
      return;
    }
  }
  saveTunnelAccount({action:"create",username,password,reverse_mappings:tunnelAccountCreateMappings?.read() || []});
});

let vpnControlBusy = false;
let vpnControlHealth = null;
let vpnRecoveryPrompted = false;
function vpnIsRunning(v) {
  return v?.enabled && !["stopped", "failed", "disabled"].includes(v.state);
}

function renderVPNWizardConnection(v) {
  localText($("vpn-wizard-apply-start"), () => t(vpnIsRunning(v)
    ? "保存、应用并重启 VPN" : "保存、应用并启动 VPN"));
  if (!vpnWizard?.watchConnection || !v) return;
  const status = $("vpn-wizard-connection");
  const states = {starting:"启动中", connecting:"连接中", connected:"已连接",
    reconnecting:"重连中", listening:"监听中", failed:"启动失败", stopped:"已停止", disabled:"已关闭"};
  const listeners = vpnWizard.server && v.state === "listening"
    ? [[v.address, t("主监听地址")], [v.udp_address, "UDP"], [v.tcp_address, "TCP/WSS"]]
      .filter(([address]) => address).map(([address, protocol]) => protocol + " " + address)
    : [];
  localText(status, () => ["VPN", t(states[v.state] || v.state), ...listeners,
    ...(v.last_error ? [t(v.last_error)] : [])].join(" · "));
  status.classList.toggle("bad", v.state === "failed" || !!v.last_error);
}

// A network change can interrupt the POST response after it committed.
// Only retry reads, and never infer success from transport failure.
async function reconcileVPN(run, error, read) {
  if (error.status || run !== epoch) throw error;
  notice("正在确认 VPN 操作结果…");
  for (const delay of [350, 1000, 2000]) {
    await new Promise(resolve => setTimeout(resolve, delay));
    if (run !== epoch) return;
    try {
      if (await read()) return;
    } catch (e) {
      if (e.status) throw e;
    }
  }
  throw Object.assign(new Error(t("尚未确认 VPN 操作结果，请检查当前状态。")), {unconfirmed:true});
}

function showVPNState(v) {
  const names = {starting:"启动中", connecting:"连接中", connected:"已连接",
    reconnecting:"重连中", listening:"监听中", failed:"启动失败", stopped:"已停止", disabled:"已关闭"};
  notice(() => v?.state === "stopped" && !v.recovery_pending && !v.last_error
    ? t(v.role === "server" ? "VPN 已停止，客户端连接已断开并清理网络设置。" : "VPN 已停止，已执行路由和 DNS 清理。")
    : ["VPN", t(names[v?.state] || v?.state || "采样中"), v?.address,
    v?.state === "connected" && v.client_ip, v?.last_error].filter(Boolean).join(" · "),
    v?.state === "failed" || !!v?.recovery_pending);
  vpnNoticeLive = true;
}

function renderVPNControls(v, fresh = true) {
  if (fresh && vpnControlHealth && (vpnControlHealth.generation !== v?.generation ||
      vpnControlHealth.client_ip !== v?.client_ip || vpnControlHealth.state !== v?.state)) clearDiagnostic();
  vpnControlHealth = v;
  if (fresh && vpnNoticeLive && v) showVPNState(v);
  renderVPNWizardConnection(v);
  const group = $("vpn-controls");
  if (!group) return;
  group.hidden = !["client", "server"].includes(v?.role);
  const server = v?.role === "server";
  const recovery = v?.role === "client" && !!v.recovery_pending;
  const running = vpnIsRunning(v);
  const busy = vpnControlBusy || (profileBusy && configSaving);
  $("vpn-start").disabled = busy || !v?.enabled || running || recovery || (server && v.can_start !== true);
  const reason = server && !running ? v.start_error || "" : "";
  $("vpn-start-warning").hidden = !reason;
  localText($("vpn-start-warning"), () => t(reason));
  localAttr($("vpn-start"), "title", () => t(reason || "启动 VPN"));
  localText($("vpn-control-help"), () => t(server
    ? "使用已应用的 VPN 配置启动监听；停止时断开 VPN 客户端并清理网络设置。"
    : "客户端启动后需手动启动 VPN；停止时恢复路由和 DNS。"));
  $("vpn-stop").disabled = busy || (!running && !recovery);
  localText($("vpn-stop"), () => t(recovery ? "清理上次 VPN" : "停止 VPN"));
  $("vpn-recovery-warning").hidden = !recovery;
  if (!recovery) vpnRecoveryPrompted = false;
  if (recovery && !vpnRecoveryPrompted && !busy) {
    vpnRecoveryPrompted = true;
    void controlVPN(false);
  }
}
async function controlVPN(start) {
  const before = vpnControlHealth, run = epoch;
  if (vpnControlBusy || profileBusy || !before) return;
  if (start && (!before.enabled || vpnIsRunning(before) || (before.role === "server" && before.can_start !== true))) return;
  if (!start && !vpnIsRunning(before) && !before.recovery_pending) return;
  if (before.recovery_pending && (start || !window.confirm(t("检测到上次由 sgate-client 启动的 VPN 可能遗留了网络设置。是否清理这些设置？")))) return;
  vpnControlBusy = true;
  vpnOperationVersion++;
  notice(start ? "正在启动 VPN…" : "正在停止 VPN…");
  renderVPNControls(before);
  try {
    let result;
    try {
      result = await api(start ? "vpn-start" : "vpn-stop", {method:"POST",body:"{}"});
    } catch (error) {
      await reconcileVPN(run, error, async () => {
        const v = (await api("stats")).health?.vpn;
        if (run !== epoch || !v || v.role !== before.role) return false;
        renderVPNControls(v);
        return start ? vpnIsRunning(v) || (v.state === "failed" && v.generation !== before.generation)
          : ["stopped","disabled"].includes(v.state) && !v.recovery_pending;
      });
    }
    if (run !== epoch) return;
    if (result?.runtime) renderRuntime(result.runtime);
    showVPNState(vpnControlHealth);
  } catch (error) {
    if (run !== epoch) return;
    if (Object.keys(error.fieldErrors || {}).length) showConfigSaveError(error);
    else {
      notice(() => errorText(error), true);
      // Subsequent successful polling can still settle a delayed transition.
      if (error.unconfirmed) vpnNoticeLive = true;
    }
  } finally {
    vpnOperationVersion++;
    vpnControlBusy = false;
    if (run === epoch) renderVPNControls(vpnControlHealth, false);
  }
}

$("vpn-start").addEventListener("click", () => controlVPN(true));
$("vpn-stop").addEventListener("click", () => controlVPN(false));

function vpnQueueObservationText(v) {
 const q=v?.stats;
 if(!v?.enabled || !Number.isFinite(q?.send_queue_max_wait_ms))return "";
 return (v.transport && !v.transport.includes("quic") ? "" : t("QUIC RTT 最近采样：")+Number(q.last_smoothed_rtt_ms||0).toFixed(1)+" ms · "+
 t("拥塞窗口/在途：")+units(q.last_congestion_window_bytes||0)+" / "+units(q.last_bytes_in_flight||0)+" · "+
 t("QUIC 丢包判定/PTO：")+(q.quic_lost_packets||0)+" / "+(q.quic_pto_events||0)+" · ")+
 (v.transport?.includes("udp") ? t("UDP 数据报发送/接收：")+(q.udp_tx_datagrams||0)+" / "+(q.udp_rx_datagrams||0)+" · "+t("UDP 接收队列丢弃：")+(q.udp_receive_queue_drops||0)+" · "+t("业务数据无隧道重传")+" · " : "")+
 t("VPN 发送队列峰值：")+(q.send_queue_peak_packets||0)+" / 64 · "+
 (v.queue_max_age ? (v.queue_max_age === "0s" ? t("队列过期丢弃：关闭") : t("队列过期时间：")+v.queue_max_age)+" · " : "")+
 t("最长排队：")+Number(q.send_queue_max_wait_ms||0).toFixed(1)+" ms · "+
 t("过期/满队列丢弃：")+(q.send_queue_expired_packets||0)+" / "+(q.send_queue_overflow_packets||0)+" · "+
 t("VPN 发送最长耗时：")+Number(q.send_datagram_max_wait_ms||0).toFixed(1)+" ms · "+
 (v.transport && !v.transport.includes("quic") ? "" : t("QUIC 准入等待累计：")+Number(q.send_admission_wait_ms||0).toFixed(1)+" ms · ")+
 t("TUN 交付最长耗时：")+Number(q.tun_delivery_max_wait_ms||0).toFixed(1)+" ms · "+
 t("TCP MSS 调整：")+(q.tcp_mss_clamped_packets||0)+" · "+
 t("分片重组超时/淘汰：")+(q.fragment_reassembly_expired_packets||0)+" / "+(q.fragment_reassembly_evicted_packets||0)+" · "+
 t("指标自 VPN 启动累计，包含各在线客户端。");
}
