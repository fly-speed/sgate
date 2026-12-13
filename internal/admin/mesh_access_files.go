package admin

import (
	"encoding/json"
	"errors"

	"sgate/internal/vpn"
)

type meshMemberEdit struct {
	vpn.MeshMember
	KeepKey bool `json:"keep_key,omitempty"`
}
type meshAccessEdit struct {
	Relay   bool   `json:"relay,omitempty"`
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Key     string `json:"key,omitempty"`
	KeepKey bool   `json:"keep_key,omitempty"`
	HasKey  bool   `json:"has_key,omitempty"`
}

func encodeMeshFile(field string, members *[]meshMemberEdit, access *[]meshAccessEdit, path string, existing bool) ([]byte, error) {
	old := map[string]string{}
	if existing {
		data, err := regularRead(path, maxVPNServerFile)
		if err != nil {
			return nil, err
		}
		defer clear(data)
		if field == "vpn-mesh-members-file" {
			rows, e := vpn.DecodeMeshMembers(data)
			if e != nil {
				return nil, e
			}
			for _, r := range rows {
				old[r.ID] = r.Key
			}
		} else {
			rows, e := vpn.DecodeMeshAccess(data)
			if e != nil {
				return nil, e
			}
			for _, r := range rows {
				old[r.ID] = r.Key
			}
		}
	}
	keyFor := func(id, key string, keep bool) (string, error) {
		if keep {
			if key != "" || old[id] == "" {
				return "", errors.New("cannot retain missing key")
			}
			return old[id], nil
		}
		return key, nil
	}
	if field == "vpn-mesh-members-file" && members != nil && access == nil {
		rows := make([]vpn.MeshMember, 0, len(*members))
		for _, r := range *members {
			key, e := keyFor(r.ID, r.Key, r.KeepKey)
			if e != nil {
				return nil, e
			}
			r.Key = key
			rows = append(rows, r.MeshMember)
		}
		return json.Marshal(rows)
	}
	if field == "vpn-mesh-access-file" && access != nil && members == nil {
		rows := make([]vpn.MeshAccessGrant, 0, len(*access))
		for _, r := range *access {
			key, e := keyFor(r.ID, r.Key, r.KeepKey)
			if e != nil {
				return nil, e
			}
			rows = append(rows, vpn.MeshAccessGrant{ID: r.ID, IP: r.IP, Key: key, Relay: r.Relay})
		}
		return json.Marshal(rows)
	}
	return nil, errors.New("invalid mesh file payload")
}
