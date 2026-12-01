//go:build !linux && !darwin && !windows

package vpn

import "errors"

func defaultPhysicalRoute() (physicalRoute, error) {
	return physicalRoute{}, errors.New("physical route discovery unsupported")
}
