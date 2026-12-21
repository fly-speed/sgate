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

func TestMeshBBRReordering(t *testing.T) {
	for raw, want := range map[string]uint64{"": 20, "2": 20, "bad": 20, "3": 3, "5": 5, "8": 8, "20": 20, "64": 64, "65": 20} {
		t.Setenv("SGATE_MESH_QUIC_BBR_REORDER", raw)
		t.Setenv("SGATE_MESH_QUIC_CC", "bbr")
		if got := meshQUICConfig().PacketReorderingThreshold; got != want {
			t.Fatalf("%q got %d want %d", raw, got, want)
		}
		t.Setenv("SGATE_MESH_QUIC_CC", "cubic")
		if meshQUICConfig().PacketReorderingThreshold != 20 || quicConfig().PacketReorderingThreshold != 0 {
			t.Fatal("non-BBR settings changed")
		}
	}
}
