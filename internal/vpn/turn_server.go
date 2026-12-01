package vpn

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/pion/turn/v5"
)

type TURNConfig struct {
	Listen, TCPListen, TLSListen string
	PublicIP                     netip.Addr
	Realm                        string
	MinPort, MaxPort             uint16
	keys                         map[string][]byte
	revision                     [32]byte
	allowLoopback                bool
}
type turnService struct {
	server   *turn.Server
	udp      net.PacketConn
	tcp, tls net.Listener
}
type TURNSnapshot struct {
	UDP         string `json:"udp,omitempty"`
	TCP         string `json:"tcp,omitempty"`
	TLS         string `json:"tls,omitempty"`
	Allocations int    `json:"allocations"`
}

func LoadTURNAccounts(c *TURNConfig, path string) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if len(b) > 64*1024 {
		return errors.New("TURN accounts file too large")
	}
	var file struct {
		Users map[string]string `json:"users"`
	}
	if json.Unmarshal(b, &file) != nil || len(file.Users) == 0 || len(file.Users) > 256 {
		return errors.New("TURN accounts require 1..256 users")
	}
	c.keys = map[string][]byte{}
	for username, password := range file.Users {
		if username == "" || len(username) > 128 || len(password) < 12 || len(password) > 1024 {
			return errors.New("TURN usernames must be 1..128 bytes and passwords 12..1024 bytes")
		}
		c.keys[username] = turn.GenerateAuthKey(username, c.Realm, password)
	}
	c.revision = sha256.Sum256(b)
	return nil
}
func (c *TURNConfig) validate() error {
	if c.Listen == "" && c.TCPListen == "" && c.TLSListen == "" {
		return errors.New("TURN requires a listener")
	}
	if !c.PublicIP.IsValid() || c.PublicIP.IsUnspecified() || c.PublicIP.IsMulticast() || c.PublicIP.IsLinkLocalUnicast() || (!c.allowLoopback && c.PublicIP.IsLoopback()) || c.Realm == "" || len(c.keys) == 0 {
		return errors.New("TURN requires a reachable relay IP, realm and credential file")
	}
	if c.MinPort == 0 || c.MaxPort < c.MinPort {
		return errors.New("invalid TURN relay port range")
	}
	for _, addr := range []string{c.Listen, c.TCPListen, c.TLSListen} {
		if addr != "" {
			if _, _, e := net.SplitHostPort(addr); e != nil {
				return errors.New("invalid TURN listener")
			}
		}
	}
	return nil
}
func listenTURN(c *TURNConfig, tlsConfig *tls.Config) (*turnService, error) {
	if e := c.validate(); e != nil {
		return nil, e
	}
	service := &turnService{}
	success := false
	defer func() {
		if !success {
			service.close()
		}
	}()
	bind := "0.0.0.0"
	if c.PublicIP.Is6() {
		bind = "::"
	}
	generator := &turn.RelayAddressGeneratorPortRange{RelayAddress: net.IP(c.PublicIP.AsSlice()), Address: bind, MinPort: c.MinPort, MaxPort: c.MaxPort}
	permission := func(_ net.Addr, peer net.IP) bool {
		ip, ok := netip.AddrFromSlice(peer)
		return ok && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() && (c.allowLoopback || !ip.IsLoopback())
	}
	var serverPointer atomic.Pointer[turn.Server]
	config := turn.ServerConfig{Realm: c.Realm, AllocationLifetime: 5 * time.Minute, AuthHandler: func(r *turn.RequestAttributes) (string, []byte, bool) {
		key, ok := c.keys[r.Username]
		if r.Realm != c.Realm {
			return "", nil, false
		}
		return r.Username, key, ok
	}, QuotaHandler: func(_, _ string, _ net.Addr) bool {
		s := serverPointer.Load()
		return s != nil && s.AllocationCount() < 512
	}}
	var err error
	if c.Listen != "" {
		service.udp, err = net.ListenPacket("udp", c.Listen)
		if err != nil {
			return nil, err
		}
		config.PacketConnConfigs = append(config.PacketConnConfigs, turn.PacketConnConfig{PacketConn: service.udp, RelayAddressGenerator: generator, PermissionHandler: permission})
	}
	if c.TCPListen != "" {
		service.tcp, err = net.Listen("tcp", c.TCPListen)
		if err != nil {
			return nil, err
		}
		config.ListenerConfigs = append(config.ListenerConfigs, turn.ListenerConfig{Listener: service.tcp, RelayAddressGenerator: generator, PermissionHandler: permission})
	}
	if c.TLSListen != "" {
		if tlsConfig == nil || (len(tlsConfig.Certificates) == 0 && tlsConfig.GetCertificate == nil) {
			return nil, errors.New("TURN TLS requires a server certificate")
		}
		t := tlsConfig.Clone()
		t.NextProtos = nil
		t.ClientAuth = tls.NoClientCert
		service.tls, err = tls.Listen("tcp", c.TLSListen, t)
		if err != nil {
			return nil, err
		}
		config.ListenerConfigs = append(config.ListenerConfigs, turn.ListenerConfig{Listener: service.tls, RelayAddressGenerator: generator, PermissionHandler: permission})
	}
	service.server, err = turn.NewServer(config)
	if err != nil {
		return nil, err
	}
	serverPointer.Store(service.server)
	success = true
	return service, nil
}
func (t *turnService) close() {
	if t == nil {
		return
	}
	if t.server != nil {
		t.server.Close()
	}
	if t.udp != nil {
		t.udp.Close()
	}
	if t.tcp != nil {
		t.tcp.Close()
	}
	if t.tls != nil {
		t.tls.Close()
	}
}
func (s *Server) TURNStatus() *TURNSnapshot {
	if s.turn == nil {
		return nil
	}
	t := s.turn
	v := &TURNSnapshot{Allocations: t.server.AllocationCount()}
	if t.udp != nil {
		v.UDP = t.udp.LocalAddr().String()
	}
	if t.tcp != nil {
		v.TCP = t.tcp.Addr().String()
	}
	if t.tls != nil {
		v.TLS = t.tls.Addr().String()
	}
	return v
}
