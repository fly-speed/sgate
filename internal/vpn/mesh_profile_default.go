//go:build !meshdiag || !linux || !amd64

package vpn

func meshReceiveSnapshot() *MeshReceiveProfile { return nil }
