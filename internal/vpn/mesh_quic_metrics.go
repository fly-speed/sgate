package vpn

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/logging"
)

// Connection-local counters, never packet contents or connection IDs in logs.
// Pending entries are taken by accept/dial or removed on handshake failure.
var meshPendingQUICMetrics sync.Map

type meshQUICMetrics struct {
	spills, carries, merged                                             atomic.Uint64
	priorityCount, priorityUS, prioritySlow                             atomic.Uint64
	relayAdmissions, deniedFeedback                                     atomic.Uint64
	batchStarts, detourRepairs                                          atomic.Uint64
	consecutivePTO                                                      atomic.Uint32
	gapRequests, gapRetries, gapReliable, gapDelivered                  atomic.Uint64
	smallFrames, smallPackets, smallRecovered                           atomic.Uint64
	lastLoss                                                            atomic.Int64
	repairSent, repairFirst, repairDuplicates, repairLateOriginal       atomic.Uint64
	localSYN                                                            atomic.Bool
	readBatches, readMessages, ackTimers, ackBatches                    atomic.Uint64
	streamRX                                                            atomic.Pointer[atomic.Uint64]
	datagramPackets, datagramFrames                                     atomic.Uint64
	reorderThreshold, reorderLoss, timeLoss                             atomic.Uint64
	cubic                                                               atomic.Bool
	gso                                                                 atomic.Bool
	cwnd, inflight, peakCWND, peakInFlight, rtt, minRTT, latestRTT, mtu atomic.Uint64
	ecnCE, ecnState                                                     atomic.Uint64
	sent, acked, lost, pto, flowBlocked                                 atomic.Uint64
}

type MeshQUICSnapshot struct {
	Spills              uint64 `json:"small_frame_overflows,omitempty"`
	Carries             uint64 `json:"small_tail_holds,omitempty"`
	Merged              uint64 `json:"small_tail_merges,omitempty"`
	PriorityCount       uint64 `json:"small_priority_count,omitempty"`
	PriorityUS          uint64 `json:"small_priority_wait_us,omitempty"`
	PrioritySlow        uint64 `json:"small_priority_ge2ms,omitempty"`
	BatchStarts         uint64 `json:"small_producer_timers,omitempty"`
	RelayAdmissions     uint64 `json:"small_relay_admissions,omitempty"`
	DeniedFeedback      uint64 `json:"small_feedback_denied,omitempty"`
	DetourRepairs       uint64 `json:"small_detour_admissions,omitempty"`
	GapRequests         uint64 `json:"small_gap_requests,omitempty"`
	GapReliable         uint64 `json:"small_gap_reliable,omitempty"`
	GapRetries          uint64 `json:"small_gap_retries,omitempty"`
	GapDelivered        uint64 `json:"small_gap_late_batches,omitempty"`
	SmallFrames         uint64 `json:"small_udp_batches_sent,omitempty"`
	SmallPackets        uint64 `json:"small_udp_packets_sent,omitempty"`
	SmallRecovered      uint64 `json:"small_udp_recovered_packets,omitempty"`
	RepairSent          uint64 `json:"repair_sent,omitempty"`
	RepairFirst         uint64 `json:"repair_first,omitempty"`
	RepairDuplicates    uint64 `json:"repair_duplicates,omitempty"`
	RepairLateOriginal  uint64 `json:"repair_late_original,omitempty"`
	ReadBatches         uint64 `json:"socket_read_batches,omitempty"`
	ReadMessages        uint64 `json:"socket_read_messages,omitempty"`
	ACKTimers           uint64 `json:"tcp_ack_timers,omitempty"`
	ACKBatches          uint64 `json:"tcp_ack_batches,omitempty"`
	DatagramPackets     uint64 `json:"datagram_packets_sent"`
	DatagramFrames      uint64 `json:"datagram_frames_sent"`
	ReorderingThreshold uint64 `json:"packet_reordering_threshold"`
	ReorderingLoss      uint64 `json:"reordering_threshold_lost_packets"`
	TimeLoss            uint64 `json:"time_threshold_lost_packets"`
	CongestionControl   string `json:"congestion_control"`
	GSO                 bool   `json:"gso"`
	ECNCE               uint64 `json:"ecn_ce_packets"`
	ECNState            uint64 `json:"ecn_state"`
	CWND                uint64 `json:"congestion_window_bytes"`
	InFlight            uint64 `json:"bytes_in_flight"`
	PeakCWND            uint64 `json:"peak_congestion_window_bytes"`
	PeakInFlight        uint64 `json:"peak_bytes_in_flight"`
	RTTUS               uint64 `json:"smoothed_rtt_us"`
	MinRTTUS            uint64 `json:"min_rtt_us"`
	LatestRTTUS         uint64 `json:"latest_rtt_us"`
	MTU                 uint64 `json:"path_mtu_bytes"`
	Sent                uint64 `json:"sent_packets"`
	Acked               uint64 `json:"acked_packets"`
	Lost                uint64 `json:"lost_packets"`
	PTO                 uint64 `json:"pto_events"`
	FlowBlocked         uint64 `json:"flow_control_blocked_events"`
}

func (m *meshQUICMetrics) snapshot() *MeshQUICSnapshot {
	if m == nil {
		return nil
	}
	algorithm := "reno"
	if m.cubic.Load() {
		algorithm = "cubic"
	}
	return &MeshQUICSnapshot{
		GapRequests: m.gapRequests.Load(), GapRetries: m.gapRetries.Load(), GapReliable: m.gapReliable.Load(), GapDelivered: m.gapDelivered.Load(),
		RelayAdmissions: m.relayAdmissions.Load(), DeniedFeedback: m.deniedFeedback.Load(),
		PriorityCount: m.priorityCount.Load(), PriorityUS: m.priorityUS.Load(), PrioritySlow: m.prioritySlow.Load(),
		Spills: m.spills.Load(), Carries: m.carries.Load(), Merged: m.merged.Load(),
		BatchStarts: m.batchStarts.Load(), DetourRepairs: m.detourRepairs.Load(),
		SmallFrames: m.smallFrames.Load(), SmallPackets: m.smallPackets.Load(), SmallRecovered: m.smallRecovered.Load(),
		RepairSent: m.repairSent.Load(), RepairFirst: m.repairFirst.Load(), RepairDuplicates: m.repairDuplicates.Load(), RepairLateOriginal: m.repairLateOriginal.Load(),
		ReadBatches: m.readBatches.Load(), ReadMessages: m.readMessages.Load(), ACKTimers: m.ackTimers.Load(), ACKBatches: m.ackBatches.Load(),
		DatagramPackets: m.datagramPackets.Load(), DatagramFrames: m.datagramFrames.Load(), CongestionControl: algorithm, ReorderingThreshold: m.reorderThreshold.Load(), ReorderingLoss: m.reorderLoss.Load(), TimeLoss: m.timeLoss.Load(), GSO: m.gso.Load(), ECNCE: m.ecnCE.Load(), ECNState: m.ecnState.Load(), CWND: m.cwnd.Load(), InFlight: m.inflight.Load(), PeakCWND: m.peakCWND.Load(), PeakInFlight: m.peakInFlight.Load(), RTTUS: m.rtt.Load(), MinRTTUS: m.minRTT.Load(), LatestRTTUS: m.latestRTT.Load(), MTU: m.mtu.Load(), Sent: m.sent.Load(), Acked: m.acked.Load(), Lost: m.lost.Load(), PTO: m.pto.Load(), FlowBlocked: m.flowBlocked.Load()}
}

func meshQUICTracer(ctx context.Context, _ logging.Perspective, _ quic.ConnectionID) *logging.ConnectionTracer {
	id := ctx.Value(quic.ConnectionTracingKey)
	m := new(meshQUICMetrics)
	m.reorderThreshold.Store(3)
	if id != nil {
		meshPendingQUICMetrics.Store(id, m)
	}
	return &logging.ConnectionTracer{
		ClosedConnection: func(error) {
			if id != nil {
				meshPendingQUICMetrics.Delete(id)
			}
		},
		UpdatedMetrics: func(rtt *logging.RTTStats, cwnd, inflight logging.ByteCount, _ int) {
			m.cwnd.Store(uint64(cwnd))
			m.inflight.Store(uint64(inflight))
			storeMax(&m.peakCWND, uint64(cwnd))
			storeMax(&m.peakInFlight, uint64(inflight))
			m.rtt.Store(uint64(rtt.SmoothedRTT().Microseconds()))
			m.minRTT.Store(uint64(rtt.MinRTT().Microseconds()))
			m.latestRTT.Store(uint64(rtt.LatestRTT().Microseconds()))
		},
		SentShortHeaderCounts: func(datagrams, blocked uint64) {
			m.sent.Add(1)
			if blocked != 0 {
				m.flowBlocked.Add(blocked)
			}
			if datagrams != 0 {
				m.datagramPackets.Add(1)
				m.datagramFrames.Add(datagrams)
			}
		},
		ReceivedShortHeaderCE: func(ce uint64) { storeMax(&m.ecnCE, ce) },
		ECNStateUpdated:       func(state logging.ECNState, _ logging.ECNStateTrigger) { m.ecnState.Store(uint64(state)) },
		AcknowledgedPacket:    func(logging.EncryptionLevel, logging.PacketNumber) { m.acked.Add(1) },
		LostPacket: func(_ logging.EncryptionLevel, _ logging.PacketNumber, reason logging.PacketLossReason) {
			m.lost.Add(1)
			m.lastLoss.Store(time.Now().UnixNano())
			if reason == logging.PacketLossReorderingThreshold {
				m.reorderLoss.Add(1)
			} else if reason == logging.PacketLossTimeThreshold {
				m.timeLoss.Add(1)
			}
		},
		UpdatedPTOCount: func(n uint32) {
			m.consecutivePTO.Store(n)
			if n > 0 {
				m.pto.Add(1)
			}
		},
		UpdatedMTU: func(n logging.ByteCount, _ bool) { m.mtu.Store(uint64(n)) },
	}
}

func takeMeshQUICMetrics(c *quic.Conn) *meshQUICMetrics {
	value, ok := meshPendingQUICMetrics.LoadAndDelete(c.Context().Value(quic.ConnectionTracingKey))
	if !ok {
		return nil
	}
	m := value.(*meshQUICMetrics)
	m.gso.Store(c.ConnectionState().GSO)
	return m
}

func meshQUICTracerProfile(cubic bool, reordering uint64) func(context.Context, logging.Perspective, quic.ConnectionID) *logging.ConnectionTracer {
	return func(ctx context.Context, p logging.Perspective, id quic.ConnectionID) *logging.ConnectionTracer {
		tracer := meshQUICTracer(ctx, p, id)
		if value, ok := meshPendingQUICMetrics.Load(ctx.Value(quic.ConnectionTracingKey)); ok {
			value.(*meshQUICMetrics).cubic.Store(cubic)
			if reordering > 0 {
				value.(*meshQUICMetrics).reorderThreshold.Store(reordering)
			}
		}
		return tracer
	}
}
