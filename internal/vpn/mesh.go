package vpn

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const meshProtocol = "sgate-mesh-v1"

// Keep six receive opportunities before declaring a silent peer dead. The
// capability is negotiated independently of transport so TCP/WSS and DTLS do
// not depend on operating-system keepalive or QUIC's idle timer.
func (h meshHello) heartbeatInterval() time.Duration {
	if !h.Heartbeat {
		return 0
	}
	if h.FastHeartbeat {
		return time.Second
	}
	return 5 * time.Second
}

type meshHello struct {
	BulkStandby    bool                      `json:"bulk_standby_v1,omitempty"`
	Bulk           bool                      `json:"bulk_tcp_v1,omitempty"`
	Redundant      bool                      `json:"interactive_copy_v1,omitempty"`
	Secondary      bool                      `json:"interactive_secondary,omitempty"`
	Interactive    bool                      `json:"interactive_tcp_v1,omitempty"`
	Parent         string                    `json:"interactive_parent,omitempty"`
	SparseStream   bool                      `json:"sparse_stream_v1,omitempty"`
	ReliableRepair bool                      `json:"small_reliable_repair_v1,omitempty"`
	GapConfirm     bool                      `json:"small_gap_confirm_v1,omitempty"`
	TailWitness    bool                      `json:"small_tail_witness_v1,omitempty"`
	GapRepair      bool                      `json:"small_gap_v1,omitempty"`
	PathBatch      bool                      `json:"small_batch_pmtu,omitempty"`
	WideBatch      bool                      `json:"small_batch_1120,omitempty"`
	SmallBatch     bool                      `json:"small_batch_v1,omitempty"`
	SmallRepair    bool                      `json:"small_repair_v1,omitempty"`
	SplitTCP       bool                      `json:"split_tcp_v1,omitempty"`
	TCPStream      bool                      `json:"tcp_stream,omitempty"`
	Preference     bool                      `json:"preference,omitempty"`
	Adaptive       bool                      `json:"adaptive_preference,omitempty"`
	SelectionNonce string                    `json:"selection_nonce,omitempty"`
	ReplaceToken   string                    `json:"replace_token,omitempty"`
	MultiHop       bool                      `json:"multi_hop,omitempty"`
	NamedRouting   bool                      `json:"named_routing,omitempty"`
	ReceiverAuth   bool                      `json:"receiver_auth,omitempty"`
	Access         bool                      `json:"access,omitempty"`
	Nonce          string                    `json:"nonce,omitempty"`
	ID             string                    `json:"id"`
	Address        *meshAddressAdvertisement `json:"address,omitempty"`
	Network        string                    `json:"network"`
	MTU            int                       `json:"mtu"`
	Heartbeat      bool                      `json:"heartbeat,omitempty"`
	FastHeartbeat  bool                      `json:"fast_heartbeat,omitempty"`
	RoutingHash    string                    `json:"routing_hash,omitempty"`
}
type meshNetwork struct {
	publishMu        sync.Mutex
	unstable         map[string]time.Time
	s                *Server
	listener         *meshListener
	mu               sync.Mutex
	initiators       map[string]string
	dialAttempts     map[string]uint64
	links            map[string]*overlayLink
	lastError        map[string]string
	wg               sync.WaitGroup
	routes           atomic.Pointer[meshRouteTable]
	startup          meshStartupQueue
	pendingIP        []meshPendingIP
	pendingReap      time.Time // minimum expiry across both handover TTLs
	settling         map[string]time.Time
	drains           map[string]meshDrain
	retiringDirect   map[string]meshRetiredLink
	routeWake        chan struct{}
	hostWake         chan struct{}
	backlogPending   atomic.Bool
	dialTransport    meshDialFunc
	preferencePolicy *meshPreferencePolicy
	preferenceProbe  func(context.Context, MeshMember, string) bool
	upgradeAfter     map[string]time.Time
}

// MeshTrafficSnapshot counts IP payload on a direct neighbor link, excluding probes
// and control traffic. A new generation starts when that link reconnects.
type MeshTrafficSnapshot struct {
	TCPLanes        int               `json:"tcp_lanes,omitempty"`
	TCPLaneTX       []uint64          `json:"tcp_lane_tx,omitempty"`
	QUIC            *MeshQUICSnapshot `json:"quic,omitempty"`
	ACKsCoalesced   uint64            `json:"tcp_acks_coalesced,omitempty"`
	TCPStream       bool              `json:"tcp_stream,omitempty"`
	TCPQueueDrops   uint64            `json:"tcp_queue_drops,omitempty"`
	TCPWindowLimits uint64            `json:"tcp_window_limits,omitempty"`
	TCPQueueDepth   int               `json:"tcp_queue_depth"`
	TCPNextWaitUS   int64             `json:"tcp_next_wait_us"`
	TCPCE           uint64            `json:"tcp_ce_marks,omitempty"`
	TCPQueuePeak    uint64            `json:"tcp_queue_peak,omitempty"`
	TCPTX           uint64            `json:"tcp_tx_ip_bytes,omitempty"`
	TCPRX           uint64            `json:"tcp_rx_ip_bytes,omitempty"`
	Generation      uint64            `json:"generation"`
	TX              uint64            `json:"tx_ip_bytes"`
	RX              uint64            `json:"rx_ip_bytes"`
}

type MeshSnapshot struct {
	RouteCost    int                  `json:"route_cost,omitempty"`
	LinkCost     int                  `json:"link_cost,omitempty"`
	Quality      *MeshQualitySnapshot `json:"link_quality,omitempty"`
	Path         []string             `json:"path,omitempty"`
	PathLinks    []MeshHopSnapshot    `json:"path_links,omitempty"`
	Connect      string               `json:"connect,omitempty"`
	Direction    string               `json:"direction,omitempty"`
	Initiator    string               `json:"initiator,omitempty"`
	Connections  int                  `json:"connections"`
	DialAttempts uint64               `json:"dial_attempts"`

	Traffic       *MeshTrafficSnapshot `json:"traffic,omitempty"`
	Pool          string               `json:"pool,omitempty"`
	Self          bool                 `json:"self,omitempty"`
	Relay         bool                 `json:"relay,omitempty"`
	TopologyKnown bool                 `json:"topology_known,omitempty"`
	Neighbors     []string             `json:"neighbors,omitempty"`
	ID            string               `json:"id"`
	IP            string               `json:"ip"`
	Endpoint      string               `json:"endpoint"`
	Online        bool                 `json:"online"`
	Error         string               `json:"error,omitempty"`
	Transport     string               `json:"transport,omitempty"`
	NextHop       string               `json:"next_hop,omitempty"`
	Hops          int                  `json:"hops,omitempty"`
}

func (m *meshNetwork) close() {
	// Outgoing mesh connections own their transports. Close both directions
	// explicitly before releasing the listening sockets.
	m.mu.Lock()
	links := make([]*overlayLink, 0, len(m.links))
	for _, l := range m.links {
		links = append(links, l)
	}
	m.mu.Unlock()
	for _, l := range links {
		l.noteEnd("local_stop", nil)
		l.conn.CloseWithError(0, "mesh node stopped")
	}
	m.listener.Close()
}

func (s *Server) MeshNodes() []MeshSnapshot {
	if s.mesh == nil {
		return nil
	}
	m := s.mesh
	m.mu.Lock()
	defer m.mu.Unlock()
	nodes := s.cfg.Mesh.routingMembers()
	out := make([]MeshSnapshot, 0, len(nodes))
	now := time.Now()
	for _, n := range nodes {
		resolved, _ := s.cfg.Mesh.member(n.ID)
		endpoint := ""
		if endpoints := n.endpoints(); len(endpoints) > 0 {
			endpoint = endpoints[0]
		}
		ip, pool := "", ""
		if resolved.IP.IsValid() {
			ip = resolved.IP.String()
		}
		if resolved.Pool.IsValid() {
			pool = resolved.Pool.String()
		}
		snapshot := MeshSnapshot{Connect: n.connectionMode(), DialAttempts: m.dialAttempts[n.ID], Pool: pool, ID: n.ID, IP: ip, Endpoint: endpoint, Self: n.ID == s.cfg.Mesh.ID, Relay: resolved.Relay, Online: n.ID == s.cfg.Mesh.ID, Error: m.lastError[n.ID]}
		if snapshot.Self {
			snapshot.TopologyKnown = true
			for _, peer := range nodes {
				if l := m.links[peer.ID]; peer.ID != n.ID && l != nil && l.conn.Context().Err() == nil {
					snapshot.Neighbors = append(snapshot.Neighbors, peer.ID)
				}
			}
		} else if l := m.links[n.ID]; l != nil && l.routing && l.conn.Context().Err() == nil && !l.topologyAt.IsZero() && now.Sub(l.topologyAt) <= meshTopologyTTL {
			snapshot.TopologyKnown = true
			for _, peer := range nodes {
				if peer.ID != n.ID && m.hasNeighbor(l, peer.ID) {
					snapshot.Neighbors = append(snapshot.Neighbors, peer.ID)
				}
			}
		}
		if route, ok := m.route(n.ID); ok && (route.hops == 1 || (!route.link.topologyAt.IsZero() && now.Sub(route.link.topologyAt) <= meshTopologyTTL)) {
			snapshot.Online = true
			snapshot.RouteCost = route.cost
			snapshot.NextHop = route.next
			snapshot.Hops = route.hops
			snapshot.Path = append([]string{s.cfg.Mesh.ID}, route.path...)
			// Legacy fixtures may have no explicit path. Never invent unknown
			// intermediate identities for an older peer.
			if len(route.path) == 0 && route.hops == 1 {
				snapshot.Path = []string{s.cfg.Mesh.ID, n.ID}
			}
			if len(snapshot.Path) == route.hops+1 {
				for i, info := range route.hopStates(now) {
					source := "peer"
					if i == 0 {
						source = "local"
					}
					snapshot.PathLinks = append(snapshot.PathLinks, MeshHopSnapshot{Cost: info.Cost, From: snapshot.Path[i], To: snapshot.Path[i+1], Transport: info.Transport, State: info.State, Source: source, AgeMS: info.AgeMS})
				}
			}
			if direct := m.links[n.ID]; direct != nil && direct.conn.Context().Err() == nil {
				snapshot.LinkCost = direct.quality.edgeCost()
				if direct.quality.outgoing.Seq > 0 {
					v := direct.quality.local
					snapshot.Quality = &v
				}
				snapshot.Connections = 1
				snapshot.Initiator = m.initiators[n.ID]
				if snapshot.Initiator == s.cfg.Mesh.ID {
					snapshot.Direction = "outbound"
				} else if snapshot.Initiator != "" {
					snapshot.Direction = "inbound"
				}
				snapshot.Traffic = &MeshTrafficSnapshot{QUIC: direct.meshQUIC.snapshot(), Generation: direct.trafficGeneration, TX: direct.trafficTX.Load(), RX: direct.trafficRX.Load()}
				if direct.meshTCP != nil {
					p := direct.meshTCP
					snapshot.Traffic.TCPStream = true
					snapshot.Traffic.ACKsCoalesced = p.acksCoalesced.Load()
					snapshot.Traffic.TCPQueueDrops = p.drops.Load()
					snapshot.Traffic.TCPQueuePeak = p.peak.Load()
					lanes := p.streams()
					snapshot.Traffic.TCPLaneTX = make([]uint64, 0, len(lanes))
					for _, lane := range lanes {
						t := snapshot.Traffic
						depth, wait, limited := lane.queue.state()
						t.TCPQueueDepth += depth
						t.TCPNextWaitUS = max(t.TCPNextWaitUS, wait)
						t.TCPWindowLimits += limited
						t.TCPCE += lane.ceMarks.Load()
						tx := lane.tx.Load()
						t.TCPTX += tx
						t.TCPLanes++
						t.TCPLaneTX = append(t.TCPLaneTX, tx)
					}
					snapshot.Traffic.TCPRX = p.rx.Load()
				}
			}
			snapshot.Transport = route.link.wire
			snapshot.Endpoint = route.link.conn.RemoteAddr().String()
		}
		out = append(out, snapshot)
	}
	return out
}
func listenMesh(s *Server) (*meshNetwork, error) {
	l, e := listenMeshTransports(s.cfg.Mesh, s.cfg.Stats, s.cfg.Network)
	if e != nil {
		return nil, e
	}
	return &meshNetwork{s: s, listener: l, routeWake: make(chan struct{}, 1), hostWake: make(chan struct{}, 1), links: map[string]*overlayLink{}, lastError: map[string]string{}}, nil
}
func (m *meshNetwork) serve(ctx context.Context) {
	defer m.wg.Wait()
	m.wg.Add(1)
	go func() { defer m.wg.Done(); m.watchTopology(ctx) }()
	if tun, ok := m.s.dev.(*TUN); ok && tun.Name() != "" {
		m.wg.Add(1)
		go func() { defer m.wg.Done(); m.watchTCPRoutes(ctx, tun.Name()) }()
	}
	for _, n := range m.s.cfg.Mesh.Members {
		if n.dialsFrom(m.s.cfg.Mesh.ID) {
			m.wg.Add(1)
			go func(n MeshMember) { defer m.wg.Done(); m.dial(ctx, n) }(n)
			m.wg.Add(1)
			go func(n MeshMember) { defer m.wg.Done(); m.watchPreference(ctx, n) }(n)
		}
	}
	admit := make(chan struct{}, 64)
	for {
		c, e := m.listener.Accept(ctx)
		if e != nil {
			return
		}
		select {
		case admit <- struct{}{}:
		default:
			c.CloseWithError(1, "mesh busy")
			continue
		}
		m.wg.Add(1)
		go func() { defer m.wg.Done(); defer func() { <-admit }(); m.accept(ctx, c) }()
	}
}
func (m *meshNetwork) dial(ctx context.Context, n MeshMember) {
	retry := 250 * time.Millisecond
	for ctx.Err() == nil {
		// A live inbound connection also serves this peer. Do not dial a
		// second connection just because this node has an active policy.
		m.mu.Lock()
		existing := m.links[n.ID]
		m.mu.Unlock()
		if existing != nil && existing.conn.Context().Err() == nil {
			select {
			case <-ctx.Done():
				return
			case <-existing.conn.Context().Done():
			}
			continue
		}
		endpoints := n.endpoints()
		for len(endpoints) > 0 {
			var connected bool
			if coldPair(endpoints) {
				var winner int
				connected, winner = m.dialColdPair(ctx, n, endpoints, retry)
				// Preserve immediate fallback after TCP authentication failure or disconnect.
				if winner == 0 {
					endpoints = endpoints[1:]
				} else {
					endpoints = nil
				}
			} else {
				connected = m.dialEndpoint(ctx, n, endpoints[0], retry, nil)
				endpoints = endpoints[1:]
			}
			if connected {
				retry = 250 * time.Millisecond
			}
			if ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			current := m.links[n.ID]
			m.mu.Unlock()
			if current != nil && current.conn.Context().Err() == nil {
				break
			}
		}
		timer := time.NewTimer(retry/2 + time.Duration(rand.Int64N(int64(retry/2)+1)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		retry = min(retry*2, 10*time.Second)
	}
}
func (m *meshNetwork) accept(ctx context.Context, c *meshConnection) {
	defer m.listener.active.Delete(c)
	defer c.CloseWithError(0, "mesh finished")
	certs := c.certs
	if len(certs) == 0 {
		return
	}
	for _, n := range m.s.cfg.Mesh.accessMembers() {
		if n.ID != m.s.cfg.Mesh.ID && len(certs[0].DNSNames) == 1 && certs[0].DNSNames[0] == n.ID {
			m.attach(ctx, c, n, false)
			return
		}
	}
}
func (m *meshNetwork) attach(ctx context.Context, c *meshConnection, n MeshMember, dial bool) bool {
	return m.attachPreference(ctx, c, n, dial, nil)
}
func (m *meshNetwork) attachPreference(ctx context.Context, c *meshConnection, n MeshMember, dial bool, attempt *meshUpgradeAttempt) (established bool) {
	return m.attachCandidate(ctx, c, n, dial, attempt, nil)
}
func (m *meshNetwork) attachCandidate(ctx context.Context, c *meshConnection, n MeshMember, dial bool, attempt *meshUpgradeAttempt, claim func() bool) (established bool) {
	direction := "inbound"
	if dial {
		direction = "outbound"
	}
	stage := "stream"
	defer func() {
		if !established {
			m.logLifecycle("handshake_rejected", n.ID, direction, c.wire, nil, stage, 0)
		}
	}()
	stopOnCancel := context.AfterFunc(ctx, func() { c.CloseWithError(0, "mesh context ended") })
	defer stopOnCancel()
	notified := false
	if attempt != nil {
		defer func() {
			if !notified {
				attempt.ready <- false
			}
		}()
	}
	defer m.listener.active.Delete(c)
	defer c.CloseWithError(0, "mesh finished")
	auth, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var st controlChannel
	var e error
	if dial {
		st, e = c.OpenStreamSync(auth)
	} else {
		st, e = c.AcceptStream(auth)
	}
	if e != nil {
		return false
	}
	st.SetDeadline(time.Now().Add(8 * time.Second))
	h := meshHello{BulkStandby: c.wire == "tcp", Bulk: c.wire == "tcp", Redundant: c.wire == "tcp", Interactive: c.wire == "tcp", SparseStream: c.wire == "quic", GapConfirm: c.wire == "quic", PathBatch: c.wire == "quic", TailWitness: c.wire == "quic", WideBatch: c.wire == "quic", ReliableRepair: c.wire == "quic", GapRepair: c.wire == "quic", SmallBatch: c.wire == "quic", SmallRepair: c.wire == "quic", SplitTCP: c.wire == "quic", TCPStream: c.wire == "quic", Preference: true, Adaptive: true, SelectionNonce: meshNonce(), ID: m.s.cfg.Mesh.ID, Network: m.s.cfg.Network.String(), MTU: m.s.cfg.MTU, Heartbeat: true, FastHeartbeat: true, RoutingHash: m.s.cfg.Mesh.routingHash()}
	if h.SelectionNonce == "" {
		return false
	}
	if attempt != nil {
		h.ReplaceToken = attempt.from.selectionID
	}
	if m.s.cfg.Mesh.addresses != nil {
		h.NamedRouting = true
		h.MultiHop = true
		h.Address, e = m.s.cfg.Mesh.localAdvertisement(time.Now())
		if e != nil {
			return false
		}
	}
	if m.s.cfg.Mesh.accessPolicy() != nil {
		h.Access = true
		h.ReceiverAuth = true
		h.Nonce = meshNonce()
		if h.Nonce == "" {
			return false
		}
	}
	stage = "hello_identity_network_mtu"
	var remote meshHello
	if dial {
		if claim != nil && c.wire == "tcp" {
			e = writeColdHello(st, h, meshTCPSample(c.connection, time.Now()))
		} else {
			e = writeJSONLimit(st, h, 64<<10)
		}
		if e == nil {
			e = readJSONLimit(st, &remote, 64<<10)
		}
	} else {
		e = readJSONLimit(st, &remote, 64<<10)
		if e == nil {
			e = writeJSONLimit(st, h, 64<<10)
		}
	}
	if e != nil || remote.ID != n.ID || remote.Network != h.Network || remote.MTU != h.MTU || !c.supportsPackets() {
		return false
	}
	// Elect before sending the access proof. Even a simultaneous hello
	// cannot authenticate two sessions or publish conflicting routes.
	if claim != nil && ((c.wire == "tcp" && !waitColdTCP(ctx, meshTCPSample(c.connection, time.Now()))) || !claim()) {
		stage = "cold_superseded"
		return false
	}
	stage = "access_source_ip"
	authConfig := *m.s.cfg.Mesh
	authConfig.access = m.s.cfg.Mesh.accessPolicy()
	authConfig.accessRuntime = nil
	var usedGrant *MeshAccessGrant
	if !dial {
		grant, err := authConfig.accessGrant(n.ID, c.RemoteAddr())
		if err != nil {
			return false
		}
		usedGrant = &grant
	}
	stage = "access_authentication"
	if err := authConfig.authenticateMesh(c, st, n, h, remote, dial); err != nil {
		if attempt == nil && remote.ReplaceToken == "" && remote.Parent == "" {
			m.setAddressError(n.ID, err)
		}
		return false
	}
	if remote.Parent != "" {
		stage = "interactive_binding"
		if dial || c.wire != "tcp" || !remote.Interactive || remote.ReplaceToken != "" {
			return false
		}
		return m.bindInteractive(c, st, n, remote.Parent, usedGrant, false, remote.Secondary, remote.Bulk)
	}
	stage = "address_advertisement"
	if m.s.cfg.Mesh.addresses != nil {
		if remote.Address == nil || remote.Address.ID != n.ID {
			m.setAddressError(n.ID, errors.New("peer must upgrade and advertise its own address range"))
			return false
		}
		if _, err := m.s.cfg.Mesh.learnAddress(remote.Address, m.s.cfg.Network, time.Now()); err != nil {
			m.setAddressError(n.ID, err)
			return false
		}
	}
	selectionID := ""
	if h.Preference && remote.Preference {
		selectionID = meshSelectionID(m.s.cfg.Mesh.ID, n.ID, h, remote)
		if selectionID == "" {
			return false
		}
	}
	initiator := n.ID
	if dial {
		initiator = m.s.cfg.Mesh.ID
	}
	upgraded := attempt != nil || remote.ReplaceToken != ""
	var replacing *overlayLink
	stage = "protocol_upgrade_guard"
	if upgraded {
		if !h.Preference || !remote.Preference {
			return false
		}
		token := remote.ReplaceToken
		if attempt != nil {
			token = h.ReplaceToken
		}
		m.mu.Lock()
		replacing = m.links[n.ID]
		valid := m.upgradeAllowedLocked(replacing, n, c.wire, initiator, token)
		m.mu.Unlock()
		if !valid || attempt != nil && replacing != attempt.from {
			return false
		}
		stage = "protocol_upgrade_confirmation"
		var limit time.Duration
		if attempt != nil {
			limit = attempt.limit
		}
		var candidate *meshQUICMetrics
		if attempt != nil && attempt.from.adaptive && attempt.from.wire == "tcp" && c.wire == "quic" && !attempt.failover {
			candidate = c.metrics
		}
		if err := meshPreferenceExchange(ctx, st, dial, m.preferenceTiming().confirm, limit, candidate, attempt != nil && attempt.from.adaptive && attempt.from.wire == "quic" && c.wire == "tcp" && limit >= 220*time.Millisecond); err != nil {
			return false
		}
	}
	st.SetDeadline(time.Time{})
	l := newOverlayTransportLink(c.connection, st, m.s.cfg.Stats)
	l.meshQUIC = c.metrics
	l.smallBatch = h.SmallBatch && remote.SmallBatch && c.metrics != nil && h.TCPStream && remote.TCPStream
	if l.smallBatch {
		l.wideBatch = h.WideBatch && remote.WideBatch
		l.pathBatch = l.wideBatch && h.PathBatch && remote.PathBatch
		l.schedule = &meshSmallSchedule{wake: make(chan struct{}, 1)}
		if h.GapRepair && remote.GapRepair {
			l.enableMeshFeedback()
		}
	}
	l.smallRepair = h.SmallRepair && remote.SmallRepair && c.metrics != nil
	if h.TCPStream && remote.TCPStream {
		stage = "tcp_stream_negotiation"
		l.meshTCP, e = openMeshTCPStream(ctx, c.connection, dial, h.SplitTCP && remote.SplitTCP)
		if e != nil {
			return false
		}
		if l.meshQUIC != nil {
			l.meshQUIC.streamRX.Store(&l.meshTCP.rx)
		}
		// ACKs remain independent of reliable data-stream loss recovery.
		l.queue = make(chan *overlayPacket, meshTCPDatagramQueueSize)
	}
	if l.history != nil && h.ReliableRepair && remote.ReliableRepair {
		stage = "repair_stream_negotiation"
		auth, cancel := context.WithTimeout(ctx, 8*time.Second)
		l.repairStream, e = openMeshStream(auth, c.connection, dial, "sgate-mesh-repair-v1\n")
		cancel()
		if e != nil {
			return false
		}
		l.history.reliable = l.repairStream
		l.history.witness = h.TailWitness && remote.TailWitness
		l.history.confirm = h.GapConfirm && remote.GapConfirm
	}
	if l.smallRepair && h.SparseStream && remote.SparseStream {
		stage = "sparse_stream_negotiation"
		auth, cancel := context.WithTimeout(ctx, 8*time.Second)
		l.sparseStream, e = openMeshStream(auth, c.connection, dial, "sgate-mesh-sparse-v1\n")
		cancel()
		if e != nil {
			return false
		}
	}
	l.wire = c.wire
	l.preferDirect = meshPreferDirect(m.s.cfg.Mesh.ID, n.ID)
	if c.wire == "tcp" {
		// Reserve bounded space for a WAN GSO burst. Keep
		// the kernel low-water mark separate from bytes already in flight.
		if h.Adaptive && remote.Adaptive && h.Preference && remote.Preference && meshTCPSample(l.conn, time.Now()).rtt >= 100*time.Millisecond {
			l.bulkExtra = meshWANBurst - queueSize
			if l.preferDirect && h.BulkStandby && remote.BulkStandby {
				l.bulkExtra += meshWANBurst
			}
		}
		l.queue = make(chan *overlayPacket, queueSize+l.bulkExtra+meshSmallReserve)
		l.bulkReady = make(chan struct{}, 1)
	}
	l.preference = h.Preference && remote.Preference
	l.adaptive = l.preference && h.Adaptive && remote.Adaptive
	// Limit only data waiting for transmission, not the in-flight BDP.
	if l.adaptive && l.wire == "tcp" {
		if r, ok := l.conn.(*recordConnection); ok {
			raw := r.raw
			if b, ok := raw.(*bufferedConnection); ok {
				raw = b.Conn
			}
			low := 256 << 10
			if l.bulkExtra > 0 {
				low = 128 << 10
			}
			_ = setTCPNotSentLowat(raw, low)
		}
	}
	l.interactiveCapable = h.Interactive && remote.Interactive && selectionID != ""
	l.bulkCapable = l.interactiveCapable && l.adaptive && h.Bulk && remote.Bulk && l.wire == "tcp"
	if l.interactiveCapable && h.Redundant && remote.Redundant {
		l.replica = new(meshReplica)
	}
	l.selectionID = selectionID
	l.bulkStandby = l.bulkCapable && h.BulkStandby && remote.BulkStandby
	l.dialEndpoint = c.endpoint
	l.meshGrant = usedGrant
	l.meshControl = true
	l.namedRouting = h.NamedRouting && remote.NamedRouting
	l.multiHop = l.namedRouting && h.MultiHop && remote.MultiHop
	l.routing = l.namedRouting || remote.RoutingHash != "" && remote.RoutingHash == h.RoutingHash
	// Legacy peers still send every five seconds; never shorten their budget.
	l.heartbeat = remote.heartbeatInterval()
	l.meshServer = m.s
	l.meshNext = n.ID
	l.allow = func(p []byte) bool { return m.s.meshOutboundAllowed(p, l.meshNext, nil) }
	// A queued datagram can outlive its chosen next hop while batching.
	// During convergence, two consecutive cost advertisements may move
	// the route out and back within one batch. Allow one extra transfer
	// only for local node pairs. Redirects bypass aggregation deadlines.
	l.reroute = func(p []byte, ingress string, redirects uint8) bool {
		src, dst, ok := ipv4(p, m.s.cfg.MTU)
		if !ok || (ingress == "" && src != m.s.cfg.Mesh.local().IP) {
			return false
		}
		dest, ok := m.s.cfg.Mesh.owner(dst)
		if !ok || redirects >= 2 || (redirects == 1 && (ingress != "" || dst != dest.IP)) {
			return false
		}
		r, ok := m.route(dest.ID)
		if !ok || r.next == n.ID || r.link == l || r.link.allow == nil || !r.link.allow(p) {
			return false
		}
		if ingress != "" {
			// Only redirect server traffic whose incoming path is still trusted.
			// Never send it back up that path. The queued copy already spent one TTL.
			origin, known := m.s.cfg.Mesh.owner(src)
			back, valid := m.route(origin.ID)
			if !known || src != origin.IP || dst != dest.IP || !valid || back.next != ingress || !back.link.routing || !r.link.routing || !meshDisjoint(back, r) {
				return false
			}
		}
		return r.link.enqueueIP(p, false, nil, redirects+1, ingress)
	}
	m.mu.Lock()
	if usedGrant != nil {
		policy := m.s.cfg.Mesh.accessPolicy()
		grant, ok := policy.grants[n.ID]
		if !ok || grant != *usedGrant {
			m.mu.Unlock()
			return false
		}
	}
	old := m.links[n.ID]
	if upgraded && old != replacing {
		m.mu.Unlock()
		return false
	}
	if m.initiators == nil {
		m.initiators = make(map[string]string)
	}
	// Simultaneous active dialing converges on the connection initiated by
	// the smaller identity. Never replace a healthy preferred connection.
	stage = "duplicate_connection"
	preferred := min(m.s.cfg.Mesh.ID, n.ID)
	if !upgraded && old != nil && old.conn.Context().Err() == nil && (m.initiators[n.ID] == initiator || m.initiators[n.ID] == preferred) {
		m.mu.Unlock()
		return false
	}
	m.initiators[n.ID] = initiator
	l.started = time.Now()
	if upgraded && old != nil && l.multiHop && old.multiHop {
		l.quality.inheritCost(&old.quality)
	}
	if l.multiHop && l.adaptive && l.quality.outgoing.Cost == 0 {
		rtt := meshTCPSample(l.conn, l.started).rtt
		if l.meshQUIC != nil {
			rtt = time.Duration(l.meshQUIC.rtt.Load()) * time.Microsecond
		}
		l.quality.seedWAN(rtt)
	}
	if l.bulkCapable && l.multiHop {
		m.seedHostLocked(l, meshTCPSample(l.conn, l.started))
	}
	m.restoreStallLocked(n.ID, l)
	m.links[n.ID] = l
	if upgraded {
		if m.upgradeAfter == nil {
			m.upgradeAfter = map[string]time.Time{}
		}
		m.upgradeAfter[n.ID] = time.Now().Add(m.preferenceTiming().cooldown)
	}
	delete(m.lastError, n.ID)
	m.rebuildRoutesLocked()
	m.mu.Unlock()
	m.publishTopology()
	established = true
	m.logLifecycle("connected", n.ID, direction, c.wire, l, "authenticated", 0)
	if attempt != nil {
		attempt.ready <- true
		notified = true
	}
	m.closeReplacedLink(ctx, old, upgraded, n.ID, c.wire)
	defer func() {
		m.mu.Lock()
		if m.links[n.ID] == l {
			m.rememberStallLocked(n.ID, l, time.Now())
			delete(m.links, n.ID)
			delete(m.initiators, n.ID)
		}
		m.rebuildRoutesLocked()
		m.mu.Unlock()
		m.publishTopology()
	}()
	// The link serializes batch delivery with receiveMu. Keep the scratch
	// slice per session, never per datagram, and release borrowed views after write.
	var hostStorage [reliableBatchPackets][]byte
	var incomingHosts meshHostBatch
	if l.routing {
		if n.Relay {
			l.inlineRelayID = n.ID
		}
		if tun, ok := m.s.dev.(*TUN); ok {
			l.inlineHost, _ = tun.backend.(meshHostWriter)
		} else {
			l.inlineHost, _ = m.s.dev.(meshHostWriter)
		}
		l.transitCache = &incomingHosts
	}
	if dial && l.interactiveCapable && l.dialEndpoint != "" {
		m.wg.Add(1)
		go func() { defer m.wg.Done(); m.watchInteractive(l, n, false, false) }()
	}
	if dial && l.bulkCapable && l.bulkExtra > 0 && l.dialEndpoint != "" {
		m.wg.Add(1)
		go func() { defer m.wg.Done(); m.watchInteractive(l, n, false, true) }()
		if l.bulkStandby {
			m.wg.Add(1)
			go func() { defer m.wg.Done(); m.watchInteractive(l, n, true, true) }()
		}
	}
	if dial && l.replica != nil && l.dialEndpoint != "" && meshTCPSample(l.conn, time.Now()).rtt >= 100*time.Millisecond {
		m.wg.Add(1)
		go func() { defer m.wg.Done(); m.watchInteractive(l, n, true, false) }()
	}
	l.run(ctx, m.s.cfg.MTU, func(p []byte) { m.s.receiveMeshPacket(n, p, nil, l, true) }, func(msg peerMessage) error {
		if msg.Kind == "mesh-keepalive" && remote.Heartbeat {
			m.probeQuality(l, msg)
			return nil
		}
		if msg.Kind == "mesh-address" {
			return m.receiveAddress(n, msg.MeshAddress, l.namedRouting)
		}
		if msg.Kind == "mesh-topology" {
			return m.receiveTopology(l, msg.MeshNeighbors)
		}
		if msg.Kind == "mesh-routes-v3" {
			return m.receiveRouteUpdate(l, msg.MeshDraining, msg.MeshPaths, msg.MeshPathDetails, msg.MeshMetric, msg.MeshNeighborIDs)
		}
		if msg.Kind == "mesh-topology-v2" {
			return m.receiveNamedTopology(l, msg.MeshNeighborIDs)
		}
		if msg.Kind == "mesh-forward" {
			if !l.routing {
				return errors.New("unnegotiated transit")
			}
			return m.forwardControl(n, msg)
		}
		if msg.Kind == "hello" {
			return errors.New("unexpected hello")
		}
		resolved, _ := m.s.cfg.Mesh.member(n.ID)
		return m.s.meshPeerMessage(resolved, msg)
	}, func(packets [][]byte) { m.s.receiveMeshBatch(n, packets, l, hostStorage[:0], &incomingHosts) })
	reason := l.endReason.Load()
	if ctx.Err() != nil {
		reason = &overlayEndReason{"context", "canceled"}
	}
	if reason == nil {
		reason = &overlayEndReason{"transport", meshErrorClass(context.Cause(c.Context()))}
	}
	m.logLifecycle("disconnected", n.ID, direction, c.wire, l, reason.Stage+":"+reason.Class, 0)
	return true
}
func (m *meshNetwork) send(ip netip.Addr, p []byte) bool {
	n, ok := m.s.cfg.Mesh.owner(ip)
	if !ok || n.ID == m.s.cfg.Mesh.ID {
		return false
	}
	route, ok := m.route(n.ID)
	if !ok {
		return m.holdStart(n, ip, p)
	}
	return route.link.send(p)
}
func (m *meshNetwork) message(id string, msg peerMessage) bool {
	route, ok := m.route(id)
	if !ok {
		return false
	}
	if route.hops > 1 {
		if !route.link.routing {
			return false
		}
		inner := msg
		msg = peerMessage{Kind: "mesh-forward", MeshOrigin: m.s.cfg.Mesh.ID, MeshDestination: id, MeshForward: &inner}
		if route.link.multiHop {
			msg.MeshVisited = []string{m.s.cfg.Mesh.ID}
			msg.MeshHopLimit = meshMaxHops
		}
	}
	return route.link.control(msg) == nil
}

func (s *Server) meshOutboundAllowed(p []byte, next string, batch *meshHostBatch) bool {
	src, dst, ok := ipv4(p, s.cfg.MTU)
	if !ok {
		return false
	}
	origin, sourceOK := s.cfg.Mesh.owner(src)
	dest, destOK := s.cfg.Mesh.owner(dst)
	if !sourceOK || !destOK || !meshHost(s.cfg.Network, src) || !meshHost(s.cfg.Network, dst) || src == origin.Pool.Addr() || src == lastIP(origin.Pool) || dst == dest.Pool.Addr() || dst == lastIP(dest.Pool) {
		return false
	}
	own := s.cfg.Mesh.local()
	route, exists := s.mesh.route(dest.ID)
	if !exists || route.next != next {
		return false
	}
	if origin.ID != own.ID {
		if !own.Relay || (route.hops > 1 && !route.link.multiHop) {
			return false
		}
	} else if src != own.IP {
		s.mu.Lock()
		source := s.peers[src]
		valid := source != nil && !source.accountRevoked.Load() && source.conn.Context().Err() == nil && (dst == dest.IP || !source.noRelay.Load())
		s.mu.Unlock()
		if !valid {
			return false
		}
	}
	if src == origin.IP && dst == dest.IP {
		if batch != nil {
			batch.remember(meshHostPair(p), route.link, route.expires)
		}
		return true
	}
	return !(src != origin.IP && dst != dest.IP && origin.Pool.Contains(src) && dest.Pool.Contains(dst)) || s.cfg.Live.Snapshot().AllowClientToClient
}

func (s *Server) receiveMesh(n MeshMember, p []byte) {
	s.receiveMeshPacket(n, p, nil, nil, false)
}
func (s *Server) receiveMeshBatch(n MeshMember, packets [][]byte, incoming *overlayLink, host [][]byte, batch *meshHostBatch) {
	batch.refresh(s)
	var relay string
	if n.Relay {
		relay = n.ID
	}
	// Cached local deliveries stay buffered until after the final flush.
	// They need not split a burst destined for the same relay.
	// Flush before a slow path, a different link or application delivery.
	var target *overlayLink
	var burst meshRelayBurst
	flush := func() {
		if burst.queued {
			target.notifyQueue(burst.urgent, true, true)
		}
		target = nil
		burst = meshRelayBurst{}
	}
	for _, p := range packets {
		if len(p) <= s.cfg.MTU && meshSmallUDP(p) {
			if next, ok := batch.lookupFrom(s, meshHostPair(p), incoming, relay); ok {
				if next == nil {
					host = append(host, p)
					continue
				}
				if target != next {
					if target != nil {
						flush()
					}
					target = next
					burst.at = time.Now()
				}
				if !next.enqueuePacket(p, true, nil, 0, n.ID, true, incoming, &burst) {
					s.cfg.Stats.drops.Add(1)
				}
				if burst.urgent {
					flush()
				}
				continue
			}
			if target != nil {
				flush()
			}
			s.receiveMeshChecked(n, p, &host, incoming, true, batch)
		} else {
			if target != nil {
				flush()
			}
			s.receiveMeshPacket(n, p, &host, incoming, true)
		}
	}
	flush()
	s.deliverMeshHost(host)
}

// The device owns no buffers after WritePackets returns. Never replay
// an accepted prefix after a partial batch write.
func (s *Server) deliverMeshHost(host [][]byte) {
	if len(host) == 0 {
		return
	}
	s.writeMu.Lock()
	n, err := writeDevicePackets(s.dev, host)
	s.writeMu.Unlock()
	clear(host)
	if err != nil && n < len(host) {
		s.cfg.Stats.meshHostWrite.Add(uint64(len(host) - n))
		s.cfg.Stats.drops.Add(uint64(len(host) - n))
	}
}
func (s *Server) receiveMeshPacket(n MeshMember, p []byte, host *[][]byte, incoming *overlayLink, hold bool) {
	s.receiveMeshChecked(n, p, host, incoming, hold, nil)
}

func (s *Server) receiveMeshChecked(n MeshMember, p []byte, host *[][]byte, incoming *overlayLink, hold bool, batch *meshHostBatch) {
	src, dst, ok := ipv4(p, s.cfg.MTU)
	local := s.cfg.Mesh.local()
	origin, sourceOK := s.cfg.Mesh.owner(src)
	dest, destOK := s.cfg.Mesh.owner(dst)
	if !ok || !sourceOK || !destOK || src == origin.Pool.Addr() || src == lastIP(origin.Pool) || dst == dest.Pool.Addr() || dst == lastIP(dest.Pool) || origin.ID == local.ID {
		s.cfg.Stats.drops.Add(1)
		return
	}
	// Ordinary members may only originate their own pool. An explicitly trusted
	// relay can carry another member's source after first-hop validation.
	if origin.ID != n.ID {
		if !n.Relay {
			s.cfg.Stats.drops.Add(1)
			return
		}
		// The immutable route table binds the authenticated connection to
		// its next hop. Recheck membership explicitly for delayed delivery.
		link := incoming
		if link == nil || !hold {
			s.mesh.mu.Lock()
			link = s.mesh.links[n.ID]
			s.mesh.mu.Unlock()
		}
		routing := link != nil && link.routing
		reverse, reverseOK := s.mesh.route(origin.ID)
		if !routing || !reverseOK || reverse.next != n.ID || (incoming != nil && (incoming != link || reverse.link != link)) {
			localUDP := hold && routing && incoming == link && reverse.next != n.ID && src == origin.IP && dst == local.IP && meshSmallUDP(p)
			if !localUDP || !reverseOK || !s.mesh.takeDrain(incoming, n.ID, origin.ID) {
				if hold && routing && incoming == link && reverseOK && reverse.next == dest.ID &&
					local.Relay && dest.ID != local.ID && src == origin.IP && dst == dest.IP &&
					p[8] > 1 && meshSmallUDP(p) && s.mesh.holdForRoute(incoming, n.ID, origin.ID, dest.ID, p) {
					return
				}
				if localUDP && s.mesh.holdIP(incoming, n.ID, origin.ID, p) {
					return
				}
				s.cfg.Stats.meshMismatch.Add(1)
				s.cfg.Stats.meshRejected.Add(1)
				s.cfg.Stats.drops.Add(1)
				return
			}
		} else if batch != nil && batch.used < len(batch.entries) && incoming != nil && src == origin.IP && dst == local.IP {
			// Only remember the current authenticated reverse path. Never
			// cache a handover exception or consume a drain permit twice.
			batch.entries[batch.used] = meshHostEntry{pair: meshHostPair(p), inbound: incoming, relay: n.ID, until: reverse.expires}
			batch.used++
		}
	}
	if src != origin.IP && dst != dest.IP && origin.Pool.Contains(src) && dest.Pool.Contains(dst) && !s.cfg.Live.Snapshot().AllowClientToClient {
		s.cfg.Stats.drops.Add(1)
		return
	}
	if len(p) == diagnosticSize {
		p = recordDiagnosticHop(p, local.IP)
	}
	if dest.ID != local.ID {
		route, exists := s.mesh.route(dest.ID)
		if !local.Relay || !exists || (route.hops > 1 && !route.link.multiHop) || route.next == n.ID || !route.link.routing {
			s.cfg.Stats.meshRelayDenied.Add(1)
			s.cfg.Stats.drops.Add(1)
			return
		}
		var downstream *meshTCPStream
		if len(p) >= 40 && p[9] == 6 {
			if rev, ok := s.mesh.route(origin.ID); ok && rev.next == n.ID && rev.link.meshTCP != nil && rev.link.meshQUIC != nil && rev.link.meshQUIC.rtt.Load() >= 20000 {
				downstream = rev.link.meshTCP
			}
		}
		if batch != nil && origin.ID == n.ID && src == origin.IP && dst == dest.IP {
			batch.remember(meshHostPair(p), route.link, route.expires)
		}
		if !route.link.enqueueClassified(p, true, downstream, 0, n.ID, false, incoming) {
			s.cfg.Stats.drops.Add(1)
		}
		return
	}

	if dst == local.IP {
		if !hold && incoming != nil {
			s.cfg.Stats.meshReleased.Add(1)
		}
		// A download served by this host has no forwarding hop to bound
		// its backlog. Apply the same feedback before handing the reverse
		// SYN/ACKs to TUN, only for direct peer hosts on WAN links.
		if src == origin.IP && origin.ID == n.ID && s.mesh != nil && len(p) >= 40 && len(p) <= 80 && p[0] == 0x45 && p[9] == 6 && 20+int(p[32]>>4)*4 == len(p) {
			if rev, ok := s.mesh.route(origin.ID); ok && rev.next == n.ID {
				l := rev.link
				if l.wire == "tcp" && l.bulkCapable {
					l.limitBulkACK(p)
				} else if rev.link.meshTCP != nil && rev.link.meshQUIC != nil && rev.link.meshQUIC.rtt.Load() >= 20000 {
					rev.link.meshTCP.selectLane(p, true).queue.limitWindowRTT(p, time.Duration(rev.link.meshQUIC.rtt.Load())*time.Microsecond)
				}
			}
		}
		if host != nil {
			if batch != nil && origin.ID == n.ID && src == origin.IP {
				batch.remember(meshHostPair(p), nil, time.Time{})
			}
			*host = append(*host, p)
			return
		}
		s.writeMu.Lock()
		_, e := writeDevicePackets(s.dev, [][]byte{p})
		s.writeMu.Unlock()
		if e != nil {
			s.cfg.Stats.meshHostWrite.Add(1)
			s.cfg.Stats.drops.Add(1)
		}
		return
	}
	s.mu.Lock()
	target := s.peers[dst]
	if target != nil && !target.accountRevoked.Load() && (src == origin.IP || !target.noRelay.Load()) {
		target.enqueue(p, s.cfg.Stats)
	} else {
		s.cfg.Stats.drops.Add(1)
	}
	s.mu.Unlock()
}

func meshDisjoint(back, forward meshRoute) bool {
	if back.next == forward.next || len(back.path) == 0 || len(forward.path) == 0 {
		return false
	}
	for _, id := range back.path {
		if slices.Contains(forward.path, id) {
			return false
		}
	}
	return true
}
