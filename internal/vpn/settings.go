package vpn

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"sgate/internal/cli"
)

// Setting describes one Web-editable integrated VPN option. Missing options in
// older service files are offered by the UI and added only when explicitly saved.
// Description is localized Web help; Usage is English command-line help.
type Setting struct{ Key, Default, Description, Usage string }

func Settings(role string) []Setting {
	s := []Setting{
		{"vpn-mode", "disabled", "独立 VPN：disabled 关闭，both 与代理共存，only 仅 VPN（保留框架及管理监听）。应用时会中断 VPN 并恢复/重建网络。", "VPN mode: disabled, both (proxy and VPN), or only (VPN with management); applying changes restarts VPN networking"},
		{"vpn-network", "10.77.0.0/24", "两端一致的 IPv4 VPN 子网，避免与现有网络重叠。", "shared IPv4 VPN subnet; must match on both ends and avoid existing networks"},
		{"vpn-mtu", "1280", "TUN MTU，576～1500 字节。", "TUN MTU in bytes (576..1500)"},
		{"vpn-queue-max-age", "0s", "发送队列过期时间，0 关闭过期丢弃（默认）；最多 1m。弱网 TCP 建议保持 0，队列容量仍有上限。", "maximum queued packet age (up to 1m; 0 disables expiry); queue capacity limits still apply"},
		{"vpn-udp-send-interval", "0s", "纯 UDP VPN 每条连接发送大包的最小间隔，0 关闭，最多 10ms；仅影响本端发送，保存后立即生效。", "minimum interval between large raw UDP VPN packets (up to 10ms; 0 disables); applies immediately"},
		{"vpn-tun-name", "", "新建设备名；Linux 默认 sgate0，macOS 自动分配 utunN。", "TUN device name (empty uses sgate0 on Linux or an automatically allocated utun device on macOS)"},
		{"vpn-manage-network", "true", "自动配置路由、DNS 或服务端 NAT；需要管理员权限。", "configure routes, DNS, or server NAT automatically; requires administrator privileges"},
		{"vpn-key-file", "", "VPN 共享密钥文件；留空复用 key-file；不是代理或 Web 账号认证。", "VPN shared key file; empty reuses key-file; separate from proxy and Web authentication"},
		{"vpn-require-account", "false", "要求配置 VPN 专用账号文件并启用账号认证；配置文件路径后自动启用。", "require VPN account authentication; also enabled when an account file is configured"},
		{"vpn-noise-rate", "0", "本端每条 VPN 连接的白噪音负载字节/秒，支持 K/M，0 关闭，上限 10M；与代理 noise-* 参数独立。", "padding payload bytes per second per VPN connection (supports K/M; maximum 10M; 0 disables); separate from proxy noise settings"},
		{"vpn-noise-traffic", "true", "业务 IP 数据传输期间允许白噪音；拥塞或有待发送业务时优先业务。", "allow VPN padding during application traffic; queued data and congestion take priority"},
		{"vpn-noise-idle", "true", "VPN 已连接但无业务 IP 数据时允许白噪音；不要求存在业务连接。", "allow VPN padding while connected without IP traffic; no application connection is required"},
		{"vpn-noise-idle-after", "1s", "连续多久没有双向业务 IP 数据视为空闲；0 使用 1s。", "no bidirectional IP data for this duration means idle (0 uses 1s)"},
	}
	if role == "server" {
		return append(s,
			Setting{"vpn-mesh-enabled", "false", "开启服务节点组网；关闭后保留节点配置，应用或重启 VPN 后生效。", "enable server mesh"},
			Setting{"vpn-mesh-relay", "false", "允许本节点作为组网中继；对端也须允许本节点作为中继。", "allow the local node to relay mesh traffic; peers must also authorize it"},
			Setting{"vpn-mesh-network", "", "本节点独立地址段（如 10.89.1.0/24），须位于 vpn-network 内；节点连接后自动通告，不能与其它节点重叠。", "local mesh address prefix within vpn-network; advertised automatically; must not overlap other nodes"},
			Setting{"vpn-mesh-ip", "", "本节点 VPN IP，须属于本节点地址段；留空使用该地址段第一个可用地址。", "local node VPN IP within vpn-mesh-network; empty uses its first host address"},
			Setting{"vpn-mesh-node-id", "", "本服务节点的唯一身份，必须匹配组网证书 DNS SAN；启用组网时必填。", "unique mesh node ID matching its certificate DNS SAN; required when mesh is enabled"},
			Setting{"vpn-mesh-listen", "0.0.0.0:8447", "服务端组网 QUIC 独立监听。", "separate QUIC mesh listener"},
			Setting{"vpn-mesh-udp-listen", "", "服务端组网 UDP/DTLS 双向证书认证监听。", "certificate-authenticated UDP/DTLS mesh listener"},
			Setting{"vpn-mesh-tcp-listen", "", "服务端组网 TCP/WSS 共用双向 TLS 监听。", "shared mutual TLS TCP/WSS mesh listener"},
			Setting{"vpn-mesh-access-file", "", "本节点接入授权文件：登记主动方节点 ID、实际来源外网 IPv4 和独立 KEY；未设置时拒绝独立入站连接，已认证出站连接仍可双向传输。", "inbound grants with initiator identity, external source IPv4 and unique key; unset rejects independent incoming sessions but permits bidirectional traffic on authenticated outgoing sessions"},
			Setting{"vpn-mesh-members-file", "", "组网成员 JSON，配置节点身份、连接端点、对端签发的 KEY 和中继授权；远端 IP 和地址段自动学习。", "mesh members JSON with identities, endpoints, peer-issued access keys and relay authorization; remote addresses are learned automatically"},
			Setting{"vpn-mesh-ca", "mesh-default/mesh-ca.pem", "组网专用可信 CA；缺省为本机测试 CA，正式部署请替换。", "trusted mesh CA PEM; local default is for testing only"},
			Setting{"vpn-mesh-cert", "mesh-default/server-a.pem", "组网节点双向认证证书；缺省为 server-a 测试证书，须与节点 ID 一致。", "mesh node mutual TLS certificate PEM; local default is the server-a test certificate"},
			Setting{"vpn-mesh-key", "mesh-default/server-a.key", "组网节点证书私钥；缺省私钥仅供本机测试，正式部署请替换。", "mesh node private key PEM; default key is for local tests and must be replaced for production"},
			Setting{"vpn-internet-egress", "false", "组网时是否同时启用客户端互联网出口 NAT；不改变服务器默认路由。", "enable client internet egress NAT in mesh mode"},
			Setting{"vpn-peer-listen", "0.0.0.0:8446", "P2P QUIC 地址发现监听，默认 0.0.0.0:8446；显式留空关闭，需要 VPN TLS 证书。", "P2P QUIC rendezvous listener; default 0.0.0.0:8446; explicitly empty disables it; requires VPN server certificate"},
			Setting{"vpn-peer-advertise", "", "P2P 公网通告地址，可填 IPv4 或域名及 UDP 端口。留空沿用 VPN 服务端地址和实际监听端口。", "Public P2P IPv4 address or hostname and UDP port. Leave empty to use the VPN server host and actual listener port."},
			Setting{"vpn-accounts-file", "", "VPN 服务端专用账号 JSON 文件，相对路径按本配置目录解析；填写后启用账号认证。", "server VPN account JSON file, relative to this configuration; nonempty enables account authentication"},
			Setting{"vpn-quic-listen", "0.0.0.0:8444", "独立 QUIC UDP 监听，不能与 quic-listen 共用 UDP 端口；配置 TCP 监听后可留空以关闭 UDP。", "QUIC UDP VPN listen address; must use a different UDP port from quic-listen; empty disables QUIC"},
			Setting{"vpn-udp-listen", "", "纯 UDP VPN 监听，例如 0.0.0.0:8445；与 QUIC 分开 UDP 端口，业务包不确认或重传，使用共享密钥加密认证。", "encrypted raw UDP VPN listen address; must use a separate UDP port from QUIC; payloads are not acknowledged or retransmitted"},
			Setting{"vpn-tcp-listen", "", "可选 TLS/TCP 与 WSS 共用监听，例如 0.0.0.0:8444；可与 VPN UDP 使用相同数字端口，不能与其他 TCP 服务共用。", "shared TLS/TCP and WSS VPN listen address; empty disables both; may share a numeric port with UDP, but not another TCP service"},
			Setting{"vpn-tcp-notsent-lowat", "0", "Linux VPN 服务端 TCP/WSS 套接字的未发送数据水位，支持 K/M，0 使用系统默认，最大 1M；重启 VPN 生效。", "Linux server TCP/WSS unsent-data low-water mark (supports K/M; maximum 1M; 0 uses system default); requires a VPN restart"},
			Setting{"vpn-turn-listen", "", "内置 TURN UDP 监听；留空关闭。", "optional built-in TURN UDP listener"},
			Setting{"vpn-turn-tcp-listen", "", "内置 TURN TCP 监听。", "optional TURN TCP listener"},
			Setting{"vpn-turn-tls-listen", "", "内置 TURN TLS 监听，复用 VPN 证书。", "optional TURN TLS listener using the VPN certificate"},
			Setting{"vpn-turn-public-ip", "", "TURN 分配端口对外可达的 IP；须放行中继端口范围。", "reachable TURN relay IP; open the relay port range"},
			Setting{"vpn-turn-realm", "sgate", "TURN 认证域。", "TURN authentication realm"},
			Setting{"vpn-turn-accounts-file", "", "留空向已授权的 P2P 客户端下发临时凭据；指定文件时仅使用文件内的固定账号。", "Empty issues temporary credentials to authorized P2P clients. A file selects static accounts only."},
			Setting{"vpn-turn-min-port", "49152", "TURN 中继端口范围下限。", "minimum TURN relay port"},
			Setting{"vpn-turn-max-port", "65535", "TURN 中继端口范围上限。", "maximum TURN relay port"},
			Setting{"vpn-tls-cert", "", "VPN 服务器证书；留空复用 tls-cert。", "VPN server certificate PEM file; empty reuses tls-cert"},
			Setting{"vpn-tls-key", "", "VPN 证书私钥；留空复用 tls-key。", "VPN server private key PEM file; empty reuses tls-key"},
			Setting{"vpn-max-clients", "64", "最多同时认证客户端数，1～254；降低上限不踢现有客户端，仅限制新连接；各客户端虚拟 IP 唯一。", "maximum authenticated VPN clients (1..254); lowering the limit does not disconnect existing clients"},
			Setting{"vpn-egress-interface", "", "macOS/Linux 物理出口网卡；留空按当前路由识别。", "macOS/Linux outbound network interface; empty detects it from the current route"},
			Setting{"vpn-host-services-enabled", "false", "允许 VPN 内网访问本机服务；仅 Linux，需自动网络管理；应用后生效，关闭或停止 VPN 自动清理专属规则，不修改公网策略。", "allow selected VPN sources to access local services; Linux with automatic network management; applies on apply; owned rules are removed on disable or stop"},
			Setting{"vpn-host-services-sources", "", "允许的来源：节点 ID（如 server-b，仅该节点 VPN IP）、VPN IPv4/CIDR，逗号分隔；* 表示整个 VPN 网段。节点未上线或地址尚未通告时不放行；默认未设置。", "comma-separated node IDs (node VPN IP only), VPN IPv4/CIDRs, or * for the VPN network; unresolved/offline nodes are not allowed; unset by default"},
			Setting{"vpn-host-services-ports", "", "允许的本机 TCP/UDP 目标端口，逗号分隔，如 tcp:8000,udp:53,tcp:8001-8010；默认未设置。启用后其它 VPN TCP/UDP 入站拒绝，ICMP 等其它协议沿用原有策略。", "local destination ports, e.g. tcp:8000,udp:53,tcp:8001-8010; unset by default; other VPN TCP/UDP input is rejected; other protocols keep existing policy"},
			Setting{"vpn-allow-private", "false", "允许访问服务器侧私网；客户端互访由 vpn-allow-client-to-client 单独控制。", "allow access to server-side private networks; VPN client communication is controlled separately by vpn-allow-client-to-client"},
			Setting{"vpn-allow-client-to-client", "false", "允许 VPN 客户端通过 VPN IP 相互访问；默认关闭，独立于 vpn-allow-private，保存后立即生效。", "allow VPN clients to communicate using VPN IPs; disabled by default, independent of vpn-allow-private; applies immediately"})
	}
	return append(s,
		Setting{"vpn-peer-mode", "relay", "relay 保持中转，auto 尝试 P2P，默认校验服务端证书。", "relay or auto; P2P verifies server certificates by default"},
		Setting{"vpn-peer-skip-verify", "false", "仅在 P2P 启用时跳过 VPN 主连接和 P2P 控制连接的服务端证书校验，无法确认服务端身份，存在中间人攻击风险。仅限测试。", "Skip server verification for VPN and P2P control connections in P2P mode. The server cannot be authenticated. Risk of interception. For testing only."},
		Setting{"vpn-peer-interface", "", "P2P 物理网卡；留空自动选择，网卡失效后自动换网重连。", "physical interface; empty auto-selects; automatically reconnect after network changes"},
		Setting{"vpn-ice-policy", "all", "all 使用标准 ICE；relay 仅 TURN；legacy 使用旧打洞协议。", "ICE policy: all, relay (TURN only), or legacy"},
		Setting{"vpn-ice-servers-file", "", "STUN/TURN 服务 JSON 数组；含 URLs 和独立 TURN 凭据，可选 TLS CA。", "STUN/TURN servers JSON array with URLs, credentials and optional TLS CA"},
		Setting{"vpn-credentials-file", "", "VPN 客户端专用凭据 JSON 文件，包含一个账号；相对路径按本配置目录解析。", "client VPN credentials JSON file containing one account, relative to this configuration"},
		Setting{"vpn-server", "", "VPN 服务端 udp://、quic://、tcp:// 或 wss://主机:端口/vpn；UDP 使用共享密钥加密，业务包不重传，其余方式使用 TLS。保存后自动重连，已停止的 VPN 不会自动启动。", "VPN server udp://, quic://, tcp://, or wss://host:port/vpn URL; UDP uses shared-key encryption without payload retransmission; other transports use TLS"},
		Setting{"vpn-tls-ca", "", "附加信任 CA；UDP P2P 也使用此 CA 校验独立控制连接；留空复用 tls-ca。", "additional trusted CA PEM, also used by UDP P2P control; empty reuses tls-ca"},
		Setting{"vpn-tls-skip-verify", "true", "默认跳过主 QUIC/TCP/WSS 服务端证书校验；设为 false 启用。P2P 使用单独的校验选项。", "skip primary QUIC/TCP/WSS server verification by default; P2P has a separate verification setting"},
		Setting{"vpn-routes", "0.0.0.0/1,128.0.0.0/1", "逗号分隔 IPv4 路由；服务端外层地址保留物理出口。", "comma-separated IPv4 VPN routes; the outer server connection retains its physical route"},
		Setting{"vpn-ip-whitelist", "", "直连 IP 白名单：逗号分隔 IPv4、CIDR 网段或起止范围（如 192.0.2.1-192.0.2.20）；优先于 VPN 和 DNS 路由，禁止与 VPN 子网重叠；需要自动管理网络，应用后重建路由。", "comma-separated IPv4 hosts, CIDRs or inclusive start-end ranges that bypass VPN; requires network management; must not overlap the VPN subnet"},
		Setting{"vpn-dns", "1.1.1.1", "VPN IPv4 DNS，逗号分隔；留空不改 DNS。", "comma-separated IPv4 VPN DNS servers; empty leaves DNS unchanged"},
		Setting{"vpn-dns-service", "Wi-Fi", "macOS 网络服务名称；Linux 使用 resolvectl。", "macOS network service name; Linux uses resolvectl"},
		Setting{"vpn-block-ipv6", "true", "首版不转发 IPv6；将公网 IPv6 导入 TUN 后丢弃，避免绕过 VPN。", "route public IPv6 traffic to the TUN device and drop it to prevent bypass; IPv6 forwarding is not supported"})
}

func MeshEnabled(fs *flag.FlagSet) bool {
	enabled := fs.Lookup("vpn-mesh-enabled")
	return enabled != nil && enabled.Value.String() == "true"
}

var legacyServerFileOptions = []string{
	"vpn-server", "vpn-client-ip", "vpn-tls-ca", "vpn-routes",
	"vpn-dns", "vpn-dns-service", "vpn-block-ipv6",
}

func IsLegacyServerFileOption(key string) bool {
	return slices.Contains(legacyServerFileOptions, key)
}

func RegisterFlags(fs *flag.FlagSet, role string) {
	if role == "client" {
		fs.String("vpn-client-ip", "", "deprecated; ignored, address is assigned by server")
	}
	if role == "server" {
		for _, key := range legacyServerFileOptions {
			cli.IgnoreFileOption(fs, key)
		}
	}
	for _, s := range Settings(role) {
		switch s.Key {
		case "vpn-host-services-enabled", "vpn-mesh-relay", "vpn-mesh-enabled", "vpn-internet-egress", "vpn-require-account", "vpn-manage-network", "vpn-allow-private", "vpn-allow-client-to-client", "vpn-block-ipv6", "vpn-noise-traffic", "vpn-noise-idle", "vpn-peer-skip-verify", "vpn-tls-skip-verify":
			fs.Bool(s.Key, s.Default == "true", s.Usage)
		case "vpn-noise-rate", "vpn-tcp-notsent-lowat":
			cli.ByteSizeVar(fs, new(int), s.Key, 0, s.Usage)
		case "vpn-noise-idle-after":
			fs.Duration(s.Key, time.Second, s.Usage)
		case "vpn-queue-max-age", "vpn-udp-send-interval":
			fs.Duration(s.Key, 0, s.Usage)
		case "vpn-mtu":
			fs.Int(s.Key, 1280, s.Usage)
		case "vpn-turn-min-port":
			fs.Int(s.Key, 49152, s.Usage)
		case "vpn-turn-max-port":
			fs.Int(s.Key, 65535, s.Usage)
		case "vpn-max-clients":
			fs.Int(s.Key, 64, s.Usage)
		default:
			fs.String(s.Key, s.Default, s.Usage)
		}
	}
}

type Prepared struct {
	baseFingerprint              string
	Config                       Config
	Network                      NetworkOptions
	Role, Mode, TUN, Fingerprint string
	Manage                       bool
	Host, Port                   string
}

// Prepare validates settings without opening devices, issuing privileged commands
// or resolving remote hosts. It is safe for Web candidate validation.
func Prepare(role string, fs *flag.FlagSet) (*Prepared, error) {
	return prepare(role, fs, false, nil)
}

// ValidateServerParameters checks the first wizard step without requiring the
// account file that can be created by the following step. It has no side effects.
func ValidateServerParameters(fs *flag.FlagSet) error {
	p, err := prepare("server", fs, true, nil)
	if err != nil || p == nil {
		return err
	}
	for _, pair := range p.Config.TLS.Certificates {
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return invalidFields("VPN 服务端证书无效", "vpn-tls-cert")
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return invalidFields("VPN 服务端证书尚未生效或已过期", "vpn-tls-cert")
		}
	}
	return nil
}

// ProbeCredentials are supplied only for an unsaved server profile. Empty
// username and password mean key-only access, never the active account.
type ProbeCredentials struct {
	Key                []byte
	Username, Password string
}

func PrepareClientProbe(fs *flag.FlagSet, credentials ProbeCredentials) (*Prepared, error) {
	return prepare("client", fs, true, &credentials)
}

func prepare(role string, fs *flag.FlagSet, skipAccounts bool, credentials *ProbeCredentials) (*Prepared, error) {
	get := func(k string) string {
		if f := fs.Lookup(k); f != nil {
			return f.Value.String()
		}
		return ""
	}
	mode := get("vpn-mode")
	if mode == "" || mode == "disabled" {
		return nil, nil
	}
	if mode != "both" && mode != "only" {
		return nil, errors.New("vpn-mode must be disabled, both or only")
	}
	p := &Prepared{Role: role, Mode: mode, TUN: get("vpn-tun-name"), Manage: get("vpn-manage-network") == "true"}
	if support := PlatformSupport(role); !support.Supported {
		return nil, invalidFields(support.Reason, "vpn-mode")
	}
	var key []byte
	if credentials != nil {
		key = credentials.Key
	} else {
		var err error
		keyPath := cli.NormalizeKeyFilePath(get("vpn-key-file"))
		if keyPath == "" {
			keyPath = get("key-file")
		}
		key, err = cli.LoadKey(keyPath)
		if err != nil {
			return nil, invalidFields("VPN 共享密钥无法加载："+err.Error(), "vpn-mode", "vpn-key-file")
		}
	}
	network, err := netip.ParsePrefix(get("vpn-network"))
	if err != nil {
		return nil, err
	}
	p, err = prepareValues(p, fs, key, network, get, skipAccounts)
	if err == nil && credentials != nil {
		p.Config.Username = credentials.Username
		p.Config.Password = credentials.Password
		p.Config.RequireAccount = credentials.Username != ""
	}
	return p, err
}
func prepareValues(p *Prepared, fs *flag.FlagSet, key []byte, network netip.Prefix, get func(string) string, skipAccounts bool) (*Prepared, error) {
	mtu := fs.Lookup("vpn-mtu").Value.(flag.Getter).Get().(int)
	noiseRate, noiseErr := cli.ParseByteSize(get("vpn-noise-rate"))
	if noiseErr != nil {
		return nil, noiseErr
	}
	idleAfter, noiseErr := time.ParseDuration(get("vpn-noise-idle-after"))
	if noiseErr != nil {
		return nil, noiseErr
	}
	p.Config = Config{Key: key, Network: network, MTU: mtu, Address: "127.0.0.1:8444", MaxClients: 64}
	p.Network = NetworkOptions{Server: p.Role == "server", Network: network, MTU: mtu, Egress: get("vpn-egress-interface"), BlockIPv6: get("vpn-block-ipv6") == "true", DNSService: get("vpn-dns-service")}
	p.Config.QueueMaxAge, noiseErr = time.ParseDuration(get("vpn-queue-max-age"))
	if noiseErr != nil {
		return nil, noiseErr
	}
	p.Config.UDPSendInterval = fs.Lookup("vpn-udp-send-interval").Value.(flag.Getter).Get().(time.Duration)
	p.Config.Noise = NoiseConfig{Rate: noiseRate, Traffic: get("vpn-noise-traffic") == "true", Idle: get("vpn-noise-idle") == "true", IdleAfter: idleAfter}
	p.Config.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	path := func(k string) string {
		v := get(k)
		if v != "" && !filepath.IsAbs(v) && get("config") != "" {
			v = filepath.Join(filepath.Dir(get("config")), v)
		}
		return v
	}
	if p.Role == "client" && get("vpn-peer-mode") == "auto" {
		p.Config.PeerInterface = get("vpn-peer-interface")
		p.Config.ICE.Policy = get("vpn-ice-policy")
		p.Config.ICE.Servers, noiseErr = LoadICEServers(path("vpn-ice-servers-file"))
		if noiseErr != nil {
			return nil, invalidFields(noiseErr.Error(), "vpn-ice-servers-file")
		}
		p.Config.ICE.revision = iceRevision(p.Config.ICE)
	}
	if p.Role == "server" && (get("vpn-turn-listen") != "" || get("vpn-turn-tcp-listen") != "" || get("vpn-turn-tls-listen") != "") {
		minPort, e1 := strconv.Atoi(get("vpn-turn-min-port"))
		maxPort, e2 := strconv.Atoi(get("vpn-turn-max-port"))
		if e1 != nil || e2 != nil || minPort < 1 || maxPort > 65535 || maxPort < minPort {
			return nil, invalidFields("invalid TURN relay port range", "vpn-turn-min-port", "vpn-turn-max-port")
		}
		t := &TURNConfig{Listen: get("vpn-turn-listen"), TCPListen: get("vpn-turn-tcp-listen"), TLSListen: get("vpn-turn-tls-listen"), Realm: get("vpn-turn-realm"), MinPort: uint16(minPort), MaxPort: uint16(maxPort)}
		t.PublicIP, noiseErr = netip.ParseAddr(get("vpn-turn-public-ip"))
		if noiseErr != nil {
			return nil, invalidFields("invalid TURN public IP", "vpn-turn-public-ip")
		}
		if file := path("vpn-turn-accounts-file"); file != "" {
			if noiseErr = LoadTURNAccounts(t, file); noiseErr != nil {
				return nil, invalidFields("cannot load TURN accounts: "+noiseErr.Error(), "vpn-turn-accounts-file")
			}
		}
		p.Config.TURN = t
	}

	p.Config.RequireAccount = !skipAccounts && get("vpn-require-account") == "true"
	accountField := "vpn-credentials-file"
	if p.Role == "server" {
		accountField = "vpn-accounts-file"
	}
	accountPath := get(accountField)
	if accountPath != "" && !filepath.IsAbs(accountPath) && get("config") != "" {
		accountPath = filepath.Join(filepath.Dir(get("config")), accountPath)
	}
	if !skipAccounts {
		if err := p.Config.LoadAccountFile(accountPath, p.Role == "server"); err != nil {
			return nil, invalidFields("无法加载 VPN 专用账号文件："+err.Error(), accountField, "vpn-require-account")
		}

	}
	if p.Role == "server" {
		p.Config.TCPNotSentLowat, noiseErr = cli.ParseByteSize(get("vpn-tcp-notsent-lowat"))
		if noiseErr != nil {
			return nil, invalidFields(noiseErr.Error(), "vpn-tcp-notsent-lowat")
		}
		p.Config.Address = get("vpn-quic-listen")
		p.Config.TCPListen = get("vpn-tcp-listen")
		p.Config.UDPListen = get("vpn-udp-listen")
		p.Config.PeerListen = get("vpn-peer-listen")
		p.Config.PeerAdvertise = get("vpn-peer-advertise")
		if p.Config.Address != "" || p.Config.TCPListen != "" || p.Config.PeerListen != "" || (p.Config.TURN != nil && p.Config.TURN.TLSListen != "") {
			certPath, keyPath := get("vpn-tls-cert"), get("vpn-tls-key")
			if certPath == "" {
				certPath = get("tls-cert")
			}
			if keyPath == "" {
				keyPath = get("tls-key")
			}
			if certPath == "" || keyPath == "" {
				return nil, invalidFields("启用 VPN 需要服务器证书和私钥：填写 vpn-tls-cert / vpn-tls-key，或配置可复用的 tls-cert / tls-key。", "vpn-mode", "vpn-tls-cert", "vpn-tls-key")
			}
			cert, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return nil, invalidFields("VPN 证书或私钥无法加载："+err.Error(), "vpn-mode", "vpn-tls-cert", "vpn-tls-key")
			}
			p.Config.TLS.Certificates = []tls.Certificate{cert}
		}
		p.Config.Address = get("vpn-quic-listen")
		p.Config.TCPListen = get("vpn-tcp-listen")
		if p.Config.Address == "" && p.Config.TCPListen == "" && p.Config.UDPListen == "" {
			return nil, invalidFields("至少配置一个 VPN 监听：vpn-quic-listen（QUIC）、vpn-udp-listen（UDP）或 vpn-tcp-listen（TCP/WSS）。", "vpn-quic-listen", "vpn-udp-listen", "vpn-tcp-listen")
		}
		if p.Config.UDPListen != "" {
			for _, other := range []string{p.Config.Address, get("quic-listen")} {
				_, a, e1 := net.SplitHostPort(other)
				_, b, e2 := net.SplitHostPort(p.Config.UDPListen)
				if e1 == nil && e2 == nil && a == b && a != "0" {
					return nil, invalidFields("vpn-udp-listen 与 QUIC UDP 监听端口冲突，请使用不同 UDP 端口。", "vpn-udp-listen")
				}
			}
		}
		p.Config.MaxClients = fs.Lookup("vpn-max-clients").Value.(flag.Getter).Get().(int)
		p.Config.AllowPrivate = get("vpn-allow-private") == "true"
		p.Config.AllowClientToClient = get("vpn-allow-client-to-client") == "true"
		p.Config.HostServices = HostServices{Enabled: get("vpn-host-services-enabled") == "true", Sources: get("vpn-host-services-sources"), Ports: get("vpn-host-services-ports")}
		p.Config.Mesh, noiseErr = MeshFromSettings(fs)
		if noiseErr != nil {
			return nil, noiseErr
		}
		if p.Config.Mesh != nil {
			p.Network.NodeIP = p.Config.Mesh.local().IP
			p.Network.MeshOnly = !p.Config.Mesh.InternetEgress
		}

		if err := p.Config.HostServices.validate(network, p.Manage, p.Config.Mesh != nil); err != nil {
			return nil, err
		}
		if q := get("quic-listen"); q != "" && p.Config.Address != "" {
			_, a, e1 := net.SplitHostPort(q)
			_, b, e2 := net.SplitHostPort(p.Config.Address)
			if e1 == nil && e2 == nil && a == b {
				return nil, invalidFields("vpn-quic-listen 与 quic-listen 不能占用同一个 UDP 端口；请为独立 VPN 配置不同端口。", "vpn-mode", "vpn-quic-listen")
			}
		}
		overlayListeners := map[string]string{"vpn-peer-listen": p.Config.PeerListen}
		if p.Config.TURN != nil {
			overlayListeners["vpn-turn-listen"] = p.Config.TURN.Listen
		}
		if p.Config.Mesh != nil {
			overlayListeners["vpn-mesh-listen"] = p.Config.Mesh.Listen
			overlayListeners["vpn-mesh-udp-listen"] = p.Config.Mesh.UDPListen
		}
		for field, addr := range overlayListeners {
			_, port, err := net.SplitHostPort(addr)
			_, proxyPort, proxyErr := net.SplitHostPort(get("quic-listen"))
			if err == nil && proxyErr == nil && port != "0" && port == proxyPort {
				return nil, invalidFields("Mesh/P2P listeners must use a different UDP port from quic-listen", field)
			}
		}
	} else {
		if err := setServerURL(p, get("vpn-server")); err != nil {
			return nil, err
		}
		p.Config.PeerMode = get("vpn-peer-mode")
		p.Config.skipCertificateVerification = get("vpn-tls-skip-verify") == "true"
		p.Config.skipPeerServerVerification = p.Config.PeerMode == "auto" && get("vpn-peer-skip-verify") == "true"
		if p.Config.skipPeerServerVerification {
			p.Config.skipCertificateVerification = true
		} else if p.Config.PeerMode == "auto" || (p.Config.Transport != "udp" && !p.Config.skipCertificateVerification) {
			roots, err := x509.SystemCertPool()
			if err != nil {
				roots = x509.NewCertPool()
			}
			ca := get("vpn-tls-ca")
			if ca == "" {
				ca = get("tls-ca")
			}
			if ca != "" {
				b, e := os.ReadFile(ca)
				if e != nil {
					return nil, invalidFields("VPN CA 文件无法读取："+e.Error(), "vpn-mode", "vpn-tls-ca")
				}
				if !installVPNTrust(p.Config.TLS, roots, b) {
					return nil, invalidFields("VPN CA 文件中没有有效的 PEM 证书。", "vpn-mode", "vpn-tls-ca")
				}
			}
			if p.Config.TLS.RootCAs == nil {
				p.Config.TLS.RootCAs = roots
			}
		}
		if raw := get("vpn-routes"); raw != "" {
			for _, r := range strings.Split(raw, ",") {
				prefix, e := netip.ParsePrefix(strings.TrimSpace(r))
				if e != nil || !prefix.Addr().Is4() {
					return nil, errors.New("vpn-routes requires IPv4 prefixes")
				}
				if prefix.Bits() == 0 {
					p.Network.Routes = append(p.Network.Routes, netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"))
				} else {
					p.Network.Routes = append(p.Network.Routes, prefix.Masked())
				}
			}
		}
		p.Network.IPWhitelist, noiseErr = ParseIPWhitelist(get("vpn-ip-whitelist"))
		if noiseErr == nil {
			noiseErr = validateIPWhitelist(p.Network.IPWhitelist, network)
		}
		if noiseErr != nil {
			return nil, invalidFields(noiseErr.Error(), "vpn-ip-whitelist")
		}
		if len(p.Network.IPWhitelist) > 0 && !p.Manage {
			return nil, invalidFields("IP 白名单需要启用自动管理网络", "vpn-ip-whitelist", "vpn-manage-network")
		}
		p.Config.IPWhitelist = p.Network.IPWhitelist
		if raw := get("vpn-dns"); raw != "" {
			for _, r := range strings.Split(raw, ",") {
				ip, e := netip.ParseAddr(strings.TrimSpace(r))
				if e != nil || !ip.Is4() {
					return nil, errors.New("vpn-dns requires IPv4 addresses")
				}
				p.Network.DNS = append(p.Network.DNS, ip)
			}
		}
	}
	if err := ValidateConfig(p.Config, p.Role == "server"); err != nil {
		return nil, err
	}
	// Include certificate material: reapplying after replacing a PEM also restarts VPN.
	values := map[string]string{}
	for _, s := range Settings(p.Role) {
		if !slices.Contains(LiveFields(p.Role), s.Key) && s.Key != "vpn-server" && s.Key != "vpn-accounts-file" {
			values[s.Key] = get(s.Key)
		}
	}
	for _, k := range []string{"key-file", "tls-cert", "tls-key", "tls-ca"} {
		values[k] = get(k)
	}
	b, _ := json.Marshal(values)
	h := sha256.New()
	h.Write(b)
	h.Write(key)
	h.Write(p.Config.ICE.revision[:])
	if p.Config.TURN != nil {
		h.Write(p.Config.TURN.revision[:])
	}
	if p.Config.Mesh != nil {
		h.Write(p.Config.Mesh.revision[:])
		h.Write([]byte(p.Config.Mesh.LocalNetwork.String() + "/" + p.Config.Mesh.LocalIP.String()))
		b, _ := json.Marshal(p.Config.Mesh.baseMembers())
		h.Write(b)
		for _, cert := range p.Config.Mesh.TLS.Certificates {
			for _, der := range cert.Certificate {
				h.Write(der)
			}
		}
		for _, subject := range p.Config.Mesh.TLS.RootCAs.Subjects() {
			h.Write(subject)
		}
	}
	if p.Role == "client" {
		h.Write(p.Config.accountRevision[:])
	}
	for _, cert := range p.Config.TLS.Certificates {
		for _, der := range cert.Certificate {
			h.Write(der)
		}
	}
	if p.Config.TLS.RootCAs != nil {
		for _, der := range p.Config.TLS.RootCAs.Subjects() {
			h.Write(der)
		}
	}
	p.baseFingerprint = hex.EncodeToString(h.Sum(nil))
	p.Fingerprint = p.baseFingerprint
	if p.Role == "client" {
		p.Fingerprint = endpointFingerprint(p.baseFingerprint, get("vpn-server"))
	} else {
		p.Fingerprint = p.serverFingerprint()
	}
	return p, nil
}

// MeshFromSettings validates mesh dependencies without requiring VPN access
// credentials, access listeners or an enabled VPN mode. It opens no sockets.
func MeshFromSettings(fs *flag.FlagSet) (*MeshConfig, error) {
	if !MeshEnabled(fs) {
		return nil, nil
	}
	get := func(key string) string {
		if f := fs.Lookup(key); f != nil {
			return f.Value.String()
		}
		return ""
	}
	id := get("vpn-mesh-node-id")
	if id == "" {
		return nil, invalidFields("开启服务节点组网需要填写节点 ID。", "vpn-mesh-node-id")
	}
	network, err := netip.ParsePrefix(get("vpn-network"))
	if err != nil || !network.Addr().Is4() || network != network.Masked() || network.Bits() < 16 || network.Bits() > 30 {
		return nil, invalidFields("组网需要有效且规范的 IPv4 VPN 网段。", "vpn-network")
	}
	path := func(key string) string {
		value := get(key)
		if value != "" && !filepath.IsAbs(value) && get("config") != "" {
			value = filepath.Join(filepath.Dir(get("config")), value)
		}
		return value
	}
	m, err := LoadMesh(id, get("vpn-mesh-listen"), path("vpn-mesh-members-file"), path("vpn-mesh-ca"), path("vpn-mesh-cert"), path("vpn-mesh-key"), get("vpn-internet-egress") == "true")
	if err != nil {
		return nil, err
	}
	m.UDPListen, m.TCPListen = get("vpn-mesh-udp-listen"), get("vpn-mesh-tcp-listen")
	m.LocalRelay = get("vpn-mesh-relay") == "true"
	if err = m.LoadAccess(path("vpn-mesh-access-file")); err != nil {
		return nil, err
	}
	if err = m.ConfigureAddresses(network, get("vpn-mesh-network"), get("vpn-mesh-ip")); err != nil {
		return nil, err
	}
	if err = m.validate(network); err != nil {
		return nil, err
	}
	used := map[string]string{}
	for _, field := range []string{"vpn-quic-listen", "vpn-udp-listen", "vpn-peer-listen", "vpn-turn-listen", "quic-listen", "vpn-mesh-listen", "vpn-mesh-udp-listen"} {
		address := get(field)
		if address == "" {
			continue
		}
		_, port, e := net.SplitHostPort(address)
		if e != nil || port == "0" {
			continue
		}
		if previous := used[port]; previous != "" && (strings.HasPrefix(field, "vpn-mesh-") || strings.HasPrefix(previous, "vpn-mesh-")) {
			return nil, invalidFields("组网 UDP 端口与其它 UDP 监听冲突，请使用不同端口。", field, previous)
		}
		used[port] = field
	}
	return m, nil
}

func (p *Prepared) Resolve(ctx context.Context) (Config, NetworkOptions, error) {
	c, n := p.Config, p.Network
	if p.Role == "client" {
		resolveCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip4", p.Host)
		if err != nil {
			return c, n, err
		}
		if len(ips) == 0 {
			return c, n, errors.New("VPN endpoint needs IPv4")
		}
		n.Endpoint = ips[0].Unmap()
		c.Address = net.JoinHostPort(n.Endpoint.String(), p.Port)
		for _, dns := range n.DNS {
			if dns == n.Endpoint {
				return c, n, errors.New("VPN DNS must differ from outer endpoint")
			}
		}
	}
	return c, n, nil
}

func (p *Prepared) serverFingerprint() string {
	h := sha256.New()
	h.Write([]byte(p.baseFingerprint))
	h.Write(p.Config.accountRevision[:])
	h.Write([]byte(p.Config.accountPath))
	if p.Config.Mesh != nil && p.Config.Mesh.access != nil {
		h.Write(p.Config.Mesh.access.revision[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}
