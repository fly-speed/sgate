package vpn

import (
	"os"
	"testing"
)

func TestMeshCCOptIn(t *testing.T) {
	for _, s := range []string{"", "bbr", "cubic", "other"} {
		t.Setenv("SGATE_MESH_QUIC_CC", s)
		c := meshQUICConfig()
		if c.UseBBRCongestionControl != (s == "bbr") || c.UseCubicCongestionControl == c.UseBBRCongestionControl || quicConfig().UseBBRCongestionControl {
			t.Fatal(s)
		}
	}
}

func TestMeshCCBuildDefault(t *testing.T) {
	t.Setenv("SGATE_MESH_QUIC_CC", "cubic")
	if err := os.Unsetenv("SGATE_MESH_QUIC_CC"); err != nil {
		t.Fatal(err)
	}
	if meshQUICConfig().UseBBRCongestionControl != (meshQUICDefaultCC == "bbr") || quicConfig().UseBBRCongestionControl {
		t.Fatal("unexpected congestion controller")
	}
}
