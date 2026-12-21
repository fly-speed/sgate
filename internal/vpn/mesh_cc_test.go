package vpn

import "testing"

func TestMeshCCOptIn(t *testing.T) {
	for _, s := range []string{"", "bbr", "cubic", "other"} {
		t.Setenv("SGATE_MESH_QUIC_CC", s)
		c := meshQUICConfig()
		if c.UseBBRCongestionControl != (s == "bbr") || c.UseCubicCongestionControl == c.UseBBRCongestionControl || quicConfig().UseBBRCongestionControl {
			t.Fatal(s)
		}
	}
}
