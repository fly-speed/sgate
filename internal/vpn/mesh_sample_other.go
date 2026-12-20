//go:build !linux

package vpn

import "time"

func meshTCPSample(connection, time.Time) meshSample           { return meshSample{} }
func meshTCPProgress(connection, time.Time) (meshSample, bool) { return meshSample{}, false }
