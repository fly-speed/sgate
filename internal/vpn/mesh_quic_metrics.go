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
	pairedGapAt                                                         atomic.Int64
	burstDeadline                                                       atomic.Int64
	gapShortConfirm                                                     atomic.Uint64
	pathFrames, pathFallback                                            atomic.Uint64
	alarmRepair                                                         atomic.Uint64
	alarmTimeout                                                        atomic.Uint64
	alarmBurst                                                          atomic.Uint64
	alarmStall                                                          atomic.Uint64
	alarmShared                                                         atomic.Uint64
	alarmDeferred                                                       atomic.Uint64
	credit                                                              atomic.Pointer[chan struct{}]
	creditBytes                                                         atomic.Uint64
	gapCreditWake, gapPartialWake                                       atomic.Uint64
	streamCovered                                                       atomic.Uint64
	gapMerged                                                           atomic.Uint64
	gapLocalFull                                                        atomic.Uint64
	gapStreamHead                                                       atomic.Uint64
	gapBlocked                                                          atomic.Uint64
	gapBurstStream                                                      atomic.Uint64
	gapCooldown                                                         atomic.Uint64
	gapMiss                                                             atomic.Uint64
	gapUncovered                                                        atomic.Uint64
	gapStreamExpired                                                    atomic.Uint64
	gapExpired                                                          atomic.Uint64
	gapFull                                                             atomic.Uint64
	gapReceived                                                         atomic.Uint64
	ackOnly, ackWithData                                                atomic.Uint64
	spills, carries, merged                                             atomic.Uint64
	priorityCopies                                                      atomic.Uint64
	priorityCount, priorityUS, prioritySlow                             atomic.Uint64
	relayAdmissions, deniedFeedback                                     atomic.Uint64
	batchStarts, detourRepairs                                          atomic.Uint64
	consecutivePTO                                                      atomic.Uint32
	inlineHost, inlineRelay, confirmedTail                              atomic.Uint64
	drainExtra, splitGaps, lateRepairs, followupGap                     atomic.Uint64
	tailSent, tailRequests                                              atomic.Uint64
	gapFirstStream, gapFirstFallback                                    atomic.Uint64
	gapRequests, gapRetries, gapReliable, gapDelivered                  atomic.Uint64
	smallFrames, smallPackets, smallRecovered                           atomic.Uint64
	lossACKs                                                            atomic.Uint64
	timeLossAt, priorTimeLossAt                                         atomic.Int64
	lastLoss, previousLoss, lastBlackoutPTO                             atomic.Int64
	repairSent, repairFirst, repairDuplicates, repairLateOriginal       atomic.Uint64
	localSYN                                                            atomic.Bool
	readBatches, readMessages, ackTimers, ackBatches                    atomic.Uint64
	streamRX                                                            atomic.Pointer[atomic.Uint64]
	datagramPackets, datagramFrames                                     atomic.Uint64
	reorderThreshold, reorderLoss, timeLoss                             atomic.Uint64
	bbr                                                                 atomic.Bool
	cubic                                                               atomic.Bool
	gso                                                                 atomic.Bool
	cwnd, inflight, peakCWND, peakInFlight, rtt, minRTT, latestRTT, mtu atomic.Uint64
	ecnCE, ecnState                                                     atomic.Uint64
	sent, acked, lost, pto, flowBlocked                                 atomic.Uint64
}

type MeshQUICSnapshot struct {
	GapShortConfirm     uint64 `json:"small_gap_short_confirm,omitempty"`
	GapPartialWake      uint64 `json:"small_gap_partial_wake,omitempty"`
	GapCreditWake       uint64 `json:"small_gap_credit_wake,omitempty"`
	PathFrames          uint64 `json:"small_path_frames,omitempty"`
	PathFallback        uint64 `json:"small_path_fallback,omitempty"`
	AlarmShared         uint64 `json:"alarm_shared,omitempty"`
	AlarmDeferred       uint64 `json:"alarm_deferred,omitempty"`
	AlarmRepair         uint64 `json:"alarm_repair,omitempty"`
	AlarmStall          uint64 `json:"alarm_stall,omitempty"`
	AlarmBurst          uint64 `json:"alarm_burst,omitempty"`
	AlarmTimeout        uint64 `json:"alarm_timeout,omitempty"`
	StreamCovered       uint64 `json:"small_gap_stream_covered,omitempty"`
	GapMerged           uint64 `json:"small_gap_merged,omitempty"`
	GapLocalFull        uint64 `json:"small_gap_local_full,omitempty"`
	GapStreamHead       uint64 `json:"small_gap_stream_head,omitempty"`
	GapBlocked          uint64 `json:"small_gap_blocked,omitempty"`
	GapBurstStream      uint64 `json:"small_gap_burst_stream,omitempty"`
	GapCooldown         uint64 `json:"small_gap_cooldown,omitempty"`
	GapMiss             uint64 `json:"small_gap_miss,omitempty"`
	GapStreamExpired    uint64 `json:"small_gap_stream_expired,omitempty"`
	GapExpired          uint64 `json:"small_gap_expired,omitempty"`
	GapFull             uint64 `json:"small_gap_full,omitempty"`
	GapReceived         uint64 `json:"small_gap_received,omitempty"`
	InlineHost          uint64 `json:"small_inline_host,omitempty"`
	InlineRelay         uint64 `json:"small_inline_relay,omitempty"`
	ConfirmedTail       uint64 `json:"small_confirmed_tail,omitempty"`
	DrainExtra          uint64 `json:"small_drain_extra,omitempty"`
	SplitGaps           uint64 `json:"small_split_gaps,omitempty"`
	LateRepairs         uint64 `json:"small_late_repairs,omitempty"`
	FollowupGap         uint64 `json:"small_followup_gap,omitempty"`
	TailSent            uint64 `json:"small_tail_sent,omitempty"`
	TailRequests        uint64 `json:"small_tail_requests,omitempty"`
	PriorityCopies      uint64 `json:"small_priority_copies,omitempty"`
	ACKOnly             uint64 `json:"quic_ack_only,omitempty"`
	ACKWithData         uint64 `json:"quic_ack_with_frames,omitempty"`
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
	if m.bbr.Load() {
		algorithm = "bbr"
	} else if m.cubic.Load() {
		algorithm = "cubic"
	}
	return &MeshQUICSnapshot{GapShortConfirm: m.gapShortConfirm.Load(),
		GapCreditWake: m.gapCreditWake.Load(), GapPartialWake: m.gapPartialWake.Load(),
		PathFrames: m.pathFrames.Load(), PathFallback: m.pathFallback.Load(),
		AlarmShared:      m.alarmShared.Load(),
		AlarmDeferred:    m.alarmDeferred.Load(),
		AlarmRepair:      m.alarmRepair.Load(),
		AlarmStall:       m.alarmStall.Load(),
		AlarmBurst:       m.alarmBurst.Load(),
		AlarmTimeout:     m.alarmTimeout.Load(),
		StreamCovered:    m.streamCovered.Load(),
		GapMerged:        m.gapMerged.Load(),
		GapLocalFull:     m.gapLocalFull.Load(),
		GapStreamHead:    m.gapStreamHead.Load(),
		GapBlocked:       m.gapBlocked.Load(),
		GapBurstStream:   m.gapBurstStream.Load(),
		GapCooldown:      m.gapCooldown.Load(),
		GapMiss:          m.gapMiss.Load(),
		GapStreamExpired: m.gapStreamExpired.Load(),
		GapExpired:       m.gapExpired.Load(),
		GapFull:          m.gapFull.Load(),
		GapReceived:      m.gapReceived.Load(),
		InlineHost:       m.inlineHost.Load(), InlineRelay: m.inlineRelay.Load(), ConfirmedTail: m.confirmedTail.Load(), DrainExtra: m.drainExtra.Load(), SplitGaps: m.splitGaps.Load(), LateRepairs: m.lateRepairs.Load(),
		FollowupGap: m.followupGap.Load(), TailSent: m.tailSent.Load(), TailRequests: m.tailRequests.Load(), GapRequests: m.gapRequests.Load(), GapRetries: m.gapRetries.Load(), GapReliable: m.gapReliable.Load(), GapDelivered: m.gapDelivered.Load(),
		RelayAdmissions: m.relayAdmissions.Load(), DeniedFeedback: m.deniedFeedback.Load(),
		PriorityCopies: m.priorityCopies.Load(), PriorityCount: m.priorityCount.Load(), PriorityUS: m.priorityUS.Load(), PrioritySlow: m.prioritySlow.Load(),
		Spills: m.spills.Load(), Carries: m.carries.Load(), Merged: m.merged.Load(),
		ACKOnly: m.ackOnly.Load(), ACKWithData: m.ackWithData.Load(), BatchStarts: m.batchStarts.Load(), DetourRepairs: m.detourRepairs.Load(),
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
			m.signalRepairCredit()
			storeMax(&m.peakCWND, uint64(cwnd))
			storeMax(&m.peakInFlight, uint64(inflight))
			m.rtt.Store(uint64(rtt.SmoothedRTT().Microseconds()))
			m.minRTT.Store(uint64(rtt.MinRTT().Microseconds()))
			m.latestRTT.Store(uint64(rtt.LatestRTT().Microseconds()))
		},
		SentShortHeaderAck: func(only bool) {
			if only {
				m.ackOnly.Add(1)
			} else {
				m.ackWithData.Add(1)
			}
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
			m.lossACKs.Store(m.acked.Load())
			m.previousLoss.Store(m.lastLoss.Load())
			at := time.Now().UnixNano()
			m.lastLoss.Store(at)
			if reason == logging.PacketLossReorderingThreshold {
				m.reorderLoss.Add(1)
			} else if reason == logging.PacketLossTimeThreshold {
				m.priorTimeLossAt.Store(m.timeLossAt.Swap(at))
				m.timeLoss.Add(1)
			}
		},
		UpdatedPTOCount: func(n uint32) {
			m.consecutivePTO.Store(n)
			if n >= 2 {
				m.lastBlackoutPTO.Store(time.Now().UnixNano())
			}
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

func meshQUICTracerProfile(cubic, bbr bool, reordering uint64) func(context.Context, logging.Perspective, quic.ConnectionID) *logging.ConnectionTracer {
	return func(ctx context.Context, p logging.Perspective, id quic.ConnectionID) *logging.ConnectionTracer {
		tracer := meshQUICTracer(ctx, p, id)
		if value, ok := meshPendingQUICMetrics.Load(ctx.Value(quic.ConnectionTracingKey)); ok {
			value.(*meshQUICMetrics).bbr.Store(bbr)
			value.(*meshQUICMetrics).cubic.Store(cubic)
			if reordering > 0 {
				value.(*meshQUICMetrics).reorderThreshold.Store(reordering)
			}
		}
		return tracer
	}
}
