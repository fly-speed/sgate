//go:build !linux

package vpn

func OpenMeshTUN(name string) (*TUN, error) { return OpenTUN(name) }
