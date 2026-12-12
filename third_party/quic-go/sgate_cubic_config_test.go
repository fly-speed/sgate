package quic

import "testing"

func TestSGATECubicSelectionSurvivesConfigNormalization(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		c := &Config{UseCubicCongestionControl: enabled, CoalesceDatagrams: enabled}
		if c.Clone().CoalesceDatagrams != enabled || populateConfig(c).CoalesceDatagrams != enabled || c.Clone().UseCubicCongestionControl != enabled || populateConfig(c).UseCubicCongestionControl != enabled {
			t.Fatal("congestion policy lost during configuration")
		}
	}
	if populateConfig(&Config{}).UseCubicCongestionControl {
		t.Fatal("default changed from Reno")
	}
}

func TestSGATEReorderingConfiguration(t *testing.T) {
	for _, n := range []uint64{0, 3, 20, 64} {
		c := &Config{PacketReorderingThreshold: n}
		if err := validateConfig(c); err != nil {
			t.Fatal(n, err)
		}
		want := n
		if want == 0 {
			want = 3
		}
		if populateConfig(c.Clone()).PacketReorderingThreshold != want {
			t.Fatal("reordering policy lost", n)
		}
	}
	for _, n := range []uint64{1, 2, 65} {
		if validateConfig(&Config{PacketReorderingThreshold: n}) == nil {
			t.Fatal("accepted invalid threshold", n)
		}
	}
}
