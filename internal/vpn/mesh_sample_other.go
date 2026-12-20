//go:build !linux

package vpn

import "time"

func meshTCPSample(connection, time.Time) meshSample { return meshSample{} }
