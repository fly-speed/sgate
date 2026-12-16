package vpn

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/pion/stun/v4"
)

// ICEServer uses standard STUN/TURN URIs. Static credentials stay local.
// Session credentials are added only to the ephemeral ICE agent configuration.
type ICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
	CAFile     string   `json:"ca_file,omitempty"`
	roots      *x509.CertPool
	caRevision [32]byte
}
type ICEConfig struct {
	Policy   string
	Servers  []ICEServer
	revision [32]byte
}

const MaxICEFileSize = 64 << 10

// ValidateICEUpload checks the JSON and URIs without opening CA paths from an upload.
func ValidateICEUpload(data []byte) error {
	return validateICEFile(data, "", false)
}

// ValidateBundleICE excludes file references from portable profiles.
func ValidateBundleICE(data []byte, policy string) error {
	return validateICEFile(data, policy, true)
}

func validateICEFile(data []byte, policy string, portable bool) error {
	if len(data) > MaxICEFileSize {
		return errors.New("ICE servers file too large")
	}
	servers, err := decodeICEServers(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if len(servers) == 0 {
		return errors.New("empty ICE server list")
	}
	for _, server := range servers {
		if portable && server.CAFile != "" {
			return errors.New("non-portable CA file")
		}
		if len(server.URLs) == 0 {
			return errors.New("missing ICE server URLs")
		}
	}
	if policy == "relay" {
		_, err = iceURLs(ICEConfig{Policy: policy, Servers: servers})
	}
	return err
}

func decodeICEServers(r io.Reader) ([]ICEServer, error) {
	d := json.NewDecoder(io.LimitReader(r, MaxICEFileSize))
	d.DisallowUnknownFields()
	var servers []ICEServer
	var e error
	if e = d.Decode(&servers); e != nil {
		return nil, errors.New("invalid ICE servers JSON")
	}
	if servers == nil {
		return nil, errors.New("ICE servers file requires a JSON array")
	}
	var trailing any
	if e = d.Decode(&trailing); e != io.EOF {
		return nil, errors.New("ICE servers file requires one JSON array")
	}
	_, e = iceURLs(ICEConfig{Servers: servers})
	if e != nil {
		return nil, e
	}
	return servers, nil
}

func LoadICEServers(path string) ([]ICEServer, error) {
	if path == "" {
		return nil, nil
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if info, e := f.Stat(); e != nil || info.Size() > MaxICEFileSize {
		return nil, errors.New("ICE servers file too large or unreadable")
	}
	servers, e := decodeICEServers(f)
	if e != nil {
		return nil, e
	}
	for j := range servers {
		if servers[j].CAFile != "" {
			p := servers[j].CAFile
			if !filepath.IsAbs(p) {
				p = filepath.Join(filepath.Dir(path), p)
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, errors.New("cannot read ICE server CA file")
			}
			roots, _ := x509.SystemCertPool()
			if roots == nil {
				roots = x509.NewCertPool()
			}
			if !roots.AppendCertsFromPEM(b) {
				return nil, errors.New("invalid ICE server CA file")
			}
			servers[j].roots = roots
			servers[j].caRevision = sha256.Sum256(b)
		}
	}
	return servers, e
}
func iceRevision(c ICEConfig) [32]byte {
	h := sha256.New()
	b, _ := json.Marshal(c.Servers)
	h.Write(b)
	for _, s := range c.Servers {
		h.Write(s.caRevision[:])
		if s.roots != nil {
			for _, v := range s.roots.Subjects() {
				h.Write(v)
			}
		}
	}
	var r [32]byte
	copy(r[:], h.Sum(nil))
	return r
}
func iceURLs(c ICEConfig) ([]*stun.URI, error) {
	if c.Policy != "" && c.Policy != "all" && c.Policy != "relay" && c.Policy != "legacy" {
		return nil, errors.New("ICE policy must be all, relay or legacy")
	}
	if len(c.Servers) > 8 {
		return nil, errors.New("at most eight ICE servers are supported")
	}
	var urls []*stun.URI
	relay := false
	for _, s := range c.Servers {
		for _, raw := range s.URLs {
			u, e := stun.ParseURI(raw)
			if e != nil {
				return nil, errors.New("invalid STUN/TURN URI")
			}
			if s.CAFile != "" && (u.Scheme != stun.SchemeTypeTURNS || u.Proto != stun.ProtoTypeTCP) {
				return nil, errors.New("ca_file requires TURN over TLS/TCP")
			}
			if u.Scheme == stun.SchemeTypeTURN || u.Scheme == stun.SchemeTypeTURNS {
				if s.Username == "" || s.Credential == "" {
					return nil, errors.New("TURN requires a username and credential")
				}
				u.Username = s.Username
				u.Password = s.Credential
				relay = true
			}
			urls = append(urls, u)
			if len(urls) > 16 {
				return nil, errors.New("at most sixteen ICE URLs are supported")
			}
		}
	}
	if c.Policy == "relay" && !relay {
		return nil, errors.New("relay ICE policy requires a TURN server")
	}
	return urls, nil
}
