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

func TestMeshInitialCredit(t *testing.T) {
	for _, cc := range []string{"bbr", "cubic"} {
		t.Setenv("SGATE_MESH_QUIC_CC", cc)
		c := meshQUICConfig()
		want := uint64(256 << 10)
		if cc == "bbr" {
			want = 1 << 20
		}
		if c.InitialStreamReceiveWindow != want || c.InitialConnectionReceiveWindow != 2*want || c.MaxStreamReceiveWindow != 8<<20 || c.MaxConnectionReceiveWindow != 16<<20 {
			t.Fatalf("%s: unexpected receive limits", cc)
		}
	}
}
