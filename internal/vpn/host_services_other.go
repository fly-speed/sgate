//go:build !linux

package vpn

import (
	"context"
	"errors"
)

func StartHostServices(_ context.Context, _ *Server, _ string, p HostServices) (func(), error) {
	if p.Enabled {
		return nil, errors.New("host service firewall requires Linux")
	}
	return func() {}, nil
}
