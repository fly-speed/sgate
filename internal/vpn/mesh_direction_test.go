package vpn

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMeshConnectionModeValidation(t *testing.T) {
	for _, tc := range []struct {
		mode, endpoint string
		valid          bool
	}{
		{"passive", "", true}, {"auto", "", false}, {"active", "", false}, {"invalid", "tcp://192.0.2.1:8447", false},
		{"auto", "tcp://192.0.2.1:8447", true}, {"active", "tcp://192.0.2.1:8447", true},
	} {
		raw := fmt.Sprintf(`[{"id":"peer","connect":%q,"endpoint":%q}]`, tc.mode, tc.endpoint)
		_, err := DecodeMeshMembers([]byte(raw))
		if (err == nil) != tc.valid {
			t.Fatalf("%s: %v", raw, err)
		}
	}
}

func TestMeshSingleConnectionBidirectionalAllTransports(t *testing.T) {
	for _, wire := range []string{"quic", "udp", "tcp", "wss"} {
		for _, initiator := range []int{0, 1, 2} { // 2: both active, including simultaneous dialing.
			t.Run(fmt.Sprintf("%s/initiator-%d", wire, initiator), func(t *testing.T) {
				nodes, _, devices := meshFixtureWithSetup(t, 2, false, func(nodes []*Server) {
					for i, node := range nodes {
						node.cfg.Mesh.Members = append([]MeshMember(nil), node.cfg.Mesh.Members...)
						node.cfg.Mesh.access = &meshAccessPolicy{grants: map[string]MeshAccessGrant{}}
						for j := range nodes {
							if i == j {
								continue
							}
							peer := &node.cfg.Mesh.Members[j]
							node.cfg.Mesh.access.grants[peer.ID] = MeshAccessGrant{ID: peer.ID, IP: "127.0.0.1", Key: strings.Repeat(fmt.Sprint(i+1), 64)}
							peer.Key = strings.Repeat(fmt.Sprint(j+1), 64)
							peer.Connect = "active"
							if initiator != 2 && i != initiator {
								peer.Connect = "passive"
								peer.Endpoint = ""
								peer.Endpoints = nil
							}
						}
					}
				}, wire)
				for round := 0; round < 3; round++ {
					for _, pair := range [][2]int{{0, 1}, {1, 0}} {
						packet := ipPacket(nodes[pair[0]].cfg.gateway().String(), nodes[pair[1]].cfg.gateway().String(), 100+round)
						devices[pair[0]].out <- packet
						receivePacket(t, devices[pair[1]], packet)
					}
				}
				// A live inbound connection suppresses subsequent outbound retries.
				time.Sleep(350 * time.Millisecond)
				for i, node := range nodes {
					for _, snap := range node.MeshNodes() {
						if snap.Self {
							continue
						}
						if !snap.Online || snap.Connections != 1 || snap.Initiator == "" {
							t.Fatalf("not a single live link: %+v", snap)
						}
						if initiator != 2 {
							want := "inbound"
							if i == initiator {
								want = "outbound"
							}
							if snap.Direction != want {
								t.Fatalf("wrong direction: %+v", snap)
							}
							if i != initiator && snap.DialAttempts != 0 {
								t.Fatalf("passive peer dialed: %+v", snap)
							}
							if i == initiator && snap.DialAttempts != 1 {
								t.Fatalf("redundant dialing: %+v", snap)
							}
						}
						generation := snap.Traffic.Generation
						time.Sleep(300 * time.Millisecond)
						for _, later := range node.MeshNodes() {
							if later.ID == snap.ID && (!later.Online || later.Traffic.Generation != generation) {
								t.Fatalf("connection churn: %+v", later)
							}
						}
					}
				}
				if initiator != 2 {
					active := nodes[initiator].mesh
					peerID := nodes[1-initiator].cfg.Mesh.ID
					active.mu.Lock()
					old := active.links[peerID]
					active.mu.Unlock()
					oldGeneration := old.trafficGeneration
					old.conn.CloseWithError(0, "test link failure")
					recovered := false
					until := time.Now().Add(8 * time.Second)
					for time.Now().Before(until) {
						recovered = true
						for _, node := range nodes {
							for _, snap := range node.MeshNodes() {
								if !snap.Self && (!snap.Online || snap.Connections != 1 || snap.Traffic == nil || node == nodes[initiator] && snap.Traffic.Generation == oldGeneration) {
									recovered = false
								}
							}
						}
						if recovered {
							break
						}
						time.Sleep(10 * time.Millisecond)
					}
					if !recovered {
						t.Fatal("active peer did not reconnect")
					}
					for _, snap := range nodes[1-initiator].MeshNodes() {
						if !snap.Self && snap.DialAttempts != 0 {
							t.Fatal("passive peer dialed on recovery")
						}
					}
					for _, pair := range [][2]int{{0, 1}, {1, 0}} {
						packet := ipPacket(nodes[pair[0]].cfg.gateway().String(), nodes[pair[1]].cfg.gateway().String(), 144)
						devices[pair[0]].out <- packet
						receivePacket(t, devices[pair[1]], packet)
					}
				}

			})
		}
	}
}
