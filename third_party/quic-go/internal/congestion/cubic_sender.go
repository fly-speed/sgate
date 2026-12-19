package congestion

import (
	"fmt"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/logging"
)

const (
	// maxDatagramSize is the default maximum packet size used in the Linux TCP implementation.
	// Used in QUIC for congestion window computations in bytes.
	initialMaxDatagramSize     = protocol.ByteCount(protocol.InitialPacketSize)
	maxBurstPackets            = 3
	renoBeta                   = 0.7 // Reno backoff factor.
	minCongestionWindowPackets = 2
	initialCongestionWindow    = 32
)

type cubicSender struct {
	hybridSlowStart HybridSlowStart
	rttStats        *utils.RTTStats
	cubic           *Cubic
	pacer           *pacer
	clock           Clock

	reno     bool
	wan      wanPacing
	delivery deliveryPacing
	burst    burstRecovery

	// Track the largest packet that has been sent.
	largestSentPacketNumber protocol.PacketNumber

	// Track the largest packet that has been acked.
	largestAckedPacketNumber protocol.PacketNumber

	// Track the largest packet number outstanding when a CWND cutback occurs.
	largestSentAtLastCutback protocol.PacketNumber

	// Whether the last loss event caused us to exit slowstart.
	// Used for stats collection of slowstartPacketsLost
	lastCutbackExitedSlowstart bool

	// Congestion window in bytes.
	congestionWindow protocol.ByteCount

	// Slow start congestion window in bytes, aka ssthresh.
	slowStartThreshold protocol.ByteCount

	// ACK counter for the Reno implementation.
	numAckedPackets uint64

	initialCongestionWindow    protocol.ByteCount
	initialMaxCongestionWindow protocol.ByteCount

	maxDatagramSize protocol.ByteCount

	lastState logging.CongestionState
	tracer    *logging.ConnectionTracer
}

var (
	_ SendAlgorithm               = &cubicSender{}
	_ SendAlgorithmWithDebugInfos = &cubicSender{}
)

// NewCubicSender makes a new cubic sender
func NewCubicSender(
	clock Clock,
	rttStats *utils.RTTStats,
	initialMaxDatagramSize protocol.ByteCount,
	reno bool,
	tracer *logging.ConnectionTracer,
) *cubicSender {
	return newCubicSender(
		clock,
		rttStats,
		reno,
		initialMaxDatagramSize,
		initialCongestionWindow*initialMaxDatagramSize,
		protocol.MaxCongestionWindowPackets*initialMaxDatagramSize,
		tracer,
	)
}

func newCubicSender(
	clock Clock,
	rttStats *utils.RTTStats,
	reno bool,
	initialMaxDatagramSize,
	initialCongestionWindow,
	initialMaxCongestionWindow protocol.ByteCount,
	tracer *logging.ConnectionTracer,
) *cubicSender {
	c := &cubicSender{
		rttStats:                   rttStats,
		largestSentPacketNumber:    protocol.InvalidPacketNumber,
		largestAckedPacketNumber:   protocol.InvalidPacketNumber,
		largestSentAtLastCutback:   protocol.InvalidPacketNumber,
		initialCongestionWindow:    initialCongestionWindow,
		initialMaxCongestionWindow: initialMaxCongestionWindow,
		congestionWindow:           initialCongestionWindow,
		slowStartThreshold:         protocol.MaxByteCount,
		cubic:                      NewCubic(clock),
		clock:                      clock,
		reno:                       reno,
		tracer:                     tracer,
		maxDatagramSize:            initialMaxDatagramSize,
	}
	c.pacer = newPacer(func() Bandwidth {
		bw := c.BandwidthEstimate()
		if c.wanQueueInflated() {
			// Pace 5% below cwnd / RTT to drain the queue while the
			// path is backed up, even when a dip has reset wan.rate.
			bw = bw * 19 / 25
		}
		if c.InSlowStart() && c.wan.ramp != 0 {
			// Grow by at most 50% per two RTTs once there is a delivery
			// estimate. Leave the congestion window and loss response intact.
			bw = min(bw, c.wan.ramp*6/5)
		}
		if rate := c.wan.rate; rate != 0 {
			// Keep headroom small near steady delivery. When the
			// post-loss filter is tracking a cut-back window, cautiously
			// probe toward the recent rate after queues have drained.
			limit := rate * 81 / 100
			base := c.rttStats.MinRTT()
			if !c.InRecovery() && c.wan.peak > rate && c.wan.start.Sub(c.wan.peakAt) <= 4*time.Second &&
				c.rttStats.SmoothedRTT() <= base+base/6 {
				limit = max(limit, min(rate*88/100, c.wan.peak*4/5))
			}
			bw = min(bw, limit)
		} else if c.wan.first >= 1024*1024*BytesPerSecond {
			// Bridge the first two delivery samples on a fast WAN.
			// Allow 12.5% growth including the pacer's gain.
			bw = min(bw, c.wan.first*9/10)
		}
		if limit := c.delivery.limit; limit != 0 {
			// newPacer adds 25% headroom. Apply the delivery ceiling after that gain.
			return min(bw, limit*4/5)
		}
		return bw
	})
	if c.tracer != nil && c.tracer.UpdatedCongestionState != nil {
		c.lastState = logging.CongestionStateSlowStart
		c.tracer.UpdatedCongestionState(logging.CongestionStateSlowStart)
	}
	return c
}

// TimeUntilSend returns when the next packet should be sent.
func (c *cubicSender) TimeUntilSend(_ protocol.ByteCount) time.Time {
	return c.pacer.timeForBudget(c.pacingTarget())
}

func (c *cubicSender) HasPacingBudget(now time.Time) bool {
	return c.pacer.Budget(now) >= c.pacingTarget()
}

// Accumulate a small batch after exhausting the bucket. Use the same
// threshold for timer and ACK-driven sends, otherwise each inbound ACK
// can break up the batch. Drain already earned credit without delay.
func (c *cubicSender) pacingTarget() protocol.ByteCount {
	// The bucket size changes on send, whereas ACKs can end recovery
	// or move cwnd into a different class before the next send. Waiting
	// for more tokens than the current bucket holds stalls the sender.
	return min(c.pacer.burstPackets*c.maxDatagramSize, c.desiredBatch())
}

// Detect sustained delay independently of packet loss. A single high
// latest RTT is insufficient. Keep startup and small relay paths unchanged.
func (c *cubicSender) wanQueueInflated() bool {
	base := c.rttStats.MinRTT()
	return !c.reno && base >= 20*time.Millisecond && !c.InSlowStart() &&
		c.congestionWindow > 40*c.maxDatagramSize && c.rttStats.SmoothedRTT() > base+base/2
}

// Ramp back to a moderate GSO batch only after a quiet, drained path.
// Use the send clock so replenishment doesn't need a timer or wall clock read.
func (c *cubicSender) wanBatchCap(now time.Time) protocol.ByteCount {
	// A new delivery sample can clear lastLoss before the quiet period
	// ends. Keep the cluster timestamp for pacing independently of the
	// ACK-driven window probe.
	if c.wanQueueInflated() {
		return 6
	}
	last := c.burst.lastLoss
	if c.burst.clusterEnd.After(last) {
		last = c.burst.clusterEnd
	}
	if last.IsZero() {
		return 12
	}
	base, rtt := c.rttStats.MinRTT(), c.rttStats.SmoothedRTT()
	if rtt > 0 && rtt <= base+base/4 && now.Sub(last) >= max(8*rtt, 500*time.Millisecond) {
		return 8
	}
	return 6
}

func (c *cubicSender) desiredBatch() protocol.ByteCount {
	mtu := c.maxDatagramSize
	if c.pacer.budgetAtLastSent >= mtu {
		return mtu
	}
	if c.delivery.limit == 0 {
		// During extended slow start avoid a wakeup for every packet
		// once a fast WAN rate is established. Keep startup and recovery
		// immediately responsive before two delivery samples are available.
		if !c.reno && c.InSlowStart() && !c.InRecovery() && c.wan.rate != 0 && c.wan.ramp != 0 && c.congestionWindow > 40*mtu && c.rttStats.MinRTT() >= 20*time.Millisecond {
			return mtu + min(5*mtu, protocol.ByteCount(c.pacer.adjustedBandwidth()/200))
		}
		// An ACK burst can release a full WAN window. In congestion
		// avoidance on small windows, amortize timer wakeups without
		// adding more than 7 ms to the next full packet's pacing delay.
		// On higher-BDP WAN transfers let a drained bucket earn
		// a GSO batch. Never delay earned credit or loss recovery.
		if !c.reno && c.congestionWindow > 40*mtu && c.rttStats.MinRTT() >= 20*time.Millisecond && !c.InSlowStart() && !c.InRecovery() {
			if c.wan.rate != 0 {
				bw := c.pacer.adjustedBandwidth()
				cap := c.wanBatchCap(c.pacer.lastSentTime)
				// Reserve a segment for timer overshoot. Targeting the
				// exact bucket capacity discards all late wakeup credit,
				// depressing the next delivered-rate sample.
				if cap < 12 {
					return mtu + min((cap-2)*mtu, protocol.ByteCount(bw*(uint64(cap)-1)/1000))
				}
				return mtu + min(10*mtu, protocol.ByteCount(bw*9/1000))
			}
			return mtu + min(5*mtu, protocol.ByteCount(c.pacer.adjustedBandwidth()/200))
		}
		if c.batchWAN() {
			// A loss can move a paced bulk transfer below 40 MTUs.
			// Retain modest batching without exceeding the seven-packet bucket.
			if c.wan.rate != 0 && c.congestionWindow >= 24*mtu {
				return mtu + min(4*mtu, protocol.ByteCount(c.pacer.adjustedBandwidth()/200))
			}
			return mtu + min(2*mtu, protocol.ByteCount(c.pacer.adjustedBandwidth()*7/1000))
		}
		return mtu
	}
	// At most 8ms of extra credit. Use the slower of delivery and cwnd rates.
	extra := protocol.ByteCount(c.pacer.adjustedBandwidth() / 125)
	return mtu + min(2*mtu, extra)
}

func (c *cubicSender) batchWAN() bool {
	return !c.reno && !c.InSlowStart() && !c.InRecovery() && c.rttStats.MinRTT() >= 20*time.Millisecond &&
		c.congestionWindow >= 10*c.maxDatagramSize && c.congestionWindow <= 40*c.maxDatagramSize
}

func (c *cubicSender) maxCongestionWindow() protocol.ByteCount {
	return c.maxDatagramSize * protocol.MaxCongestionWindowPackets
}

func (c *cubicSender) minCongestionWindow() protocol.ByteCount {
	return c.maxDatagramSize * minCongestionWindowPackets
}

func (c *cubicSender) OnPacketSent(
	sentTime time.Time,
	_ protocol.ByteCount,
	packetNumber protocol.PacketNumber,
	bytes protocol.ByteCount,
	isRetransmittable bool,
) {
	// WAN mesh receivers can drain a window of packets per wakeup. Keep
	// enough earned credit for a GSO burst after the resulting ACK gap.
	// The bandwidth estimate and congestion window still gate every send.
	if !c.reno {
		c.pacer.burstPackets = maxBurstSizePackets
		if c.delivery.limit != 0 {
			c.pacer.burstPackets = 4
		} else if c.rttStats.MinRTT() >= 20*time.Millisecond && c.InRecovery() {
			// Avoid dumping accumulated pacing credit immediately after loss.
			c.pacer.burstPackets = 4
		} else if c.batchWAN() {
			c.pacer.burstPackets = 7
		} else if c.rttStats.MinRTT() >= 20*time.Millisecond && !c.InSlowStart() {
			c.pacer.burstPackets = c.wanBatchCap(sentTime)
		} else if c.rttStats.SmoothedRTT() >= 20*time.Millisecond {
			c.pacer.burstPackets = 18
			if c.rttStats.MinRTT() >= 20*time.Millisecond && c.wan.ramp != 0 {
				// A compressed ACK train should not release a full
				// startup burst once a WAN delivery sample is known.
				c.pacer.burstPackets = 8
			}
		}
	}
	c.pacer.SentPacket(sentTime, bytes)
	if !isRetransmittable {
		return
	}
	c.largestSentPacketNumber = packetNumber
	c.hybridSlowStart.OnPacketSent(packetNumber)
}

func (c *cubicSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < c.GetCongestionWindow()
}

func (c *cubicSender) InRecovery() bool {
	return c.largestAckedPacketNumber != protocol.InvalidPacketNumber && c.largestAckedPacketNumber <= c.largestSentAtLastCutback
}

func (c *cubicSender) InSlowStart() bool {
	return c.GetCongestionWindow() < c.slowStartThreshold
}

func (c *cubicSender) GetCongestionWindow() protocol.ByteCount {
	return c.congestionWindow
}

func (c *cubicSender) MaybeExitSlowStart() {
	if c.InSlowStart() &&
		c.hybridSlowStart.ShouldExitSlowStart(c.rttStats.LatestRTT(), c.rttStats.MinRTT(), c.GetCongestionWindow()/c.maxDatagramSize) {
		// exit slow start
		c.slowStartThreshold = c.congestionWindow
		c.maybeTraceStateChange(logging.CongestionStateCongestionAvoidance)
	}
}

func (c *cubicSender) OnPacketAcked(
	ackedPacketNumber protocol.PacketNumber,
	ackedBytes protocol.ByteCount,
	priorInFlight protocol.ByteCount,
	eventTime time.Time,
) {
	var target protocol.ByteCount
	if !c.reno {
		target = c.burst.ack(eventTime, ackedBytes, c.maxDatagramSize, c.rttStats.MinRTT(), c.rttStats.SmoothedRTT())
		c.wan.ack(eventTime, ackedBytes, c.rttStats.MinRTT())
		if c.InSlowStart() {
			c.wan.startup(eventTime, ackedBytes, c.rttStats.MinRTT())
		}
		c.delivery.ack(eventTime, ackedBytes, c.maxDatagramSize, c.rttStats.MinRTT())
	}
	c.largestAckedPacketNumber = max(ackedPacketNumber, c.largestAckedPacketNumber)
	if c.InRecovery() {
		return
	}
	old := c.congestionWindow
	c.maybeIncreaseCwnd(ackedPacketNumber, ackedBytes, priorInFlight, eventTime)
	if target > c.congestionWindow && !c.InSlowStart() && priorInFlight+c.maxDatagramSize >= old {
		step := ackedBytes / 4
		// Only accelerate the initial climb from a deep cutback on a
		// drained path. Retain the normal step near the measured BDP.
		if target >= 24*c.maxDatagramSize && old < target/2 &&
			c.rttStats.SmoothedRTT() <= c.rttStats.MinRTT()*9/8 {
			step = max(step, min(ackedBytes/2, target/2-old))
		}
		floor := min(c.maxCongestionWindow(), target, old+step)
		if floor > c.congestionWindow {
			c.congestionWindow = floor
			// Rebase CUBIC on the recovered window for the next ACK.
			c.cubic.OnApplicationLimited()
		}
	}
	if c.InSlowStart() {
		c.hybridSlowStart.OnPacketAcked(ackedPacketNumber)
	}
}

func (c *cubicSender) OnCongestionEvent(packetNumber protocol.PacketNumber, lostBytes, priorInFlight protocol.ByteCount) {
	if !c.reno {
		c.delivery.lost += lostBytes
		now := c.clock.Now()
		base := c.rttStats.MinRTT()
		if lostBytes == 0 || c.rttStats.SmoothedRTT() > base+base/4 {
			c.wan.skipDip = false
		} else if c.wan.rate != 0 && (c.burst.lastLoss.IsZero() || now.Sub(c.burst.lastLoss) > time.Second) {
			c.wan.skipDip = true
		}
		c.burst.loss(now, lostBytes)
	}
	// TCP NewReno (RFC6582) says that once a loss occurs, any losses in packets
	// already sent should be treated as a single loss event, since it's expected.
	if packetNumber <= c.largestSentAtLastCutback {
		return
	}
	c.lastCutbackExitedSlowstart = c.InSlowStart()
	c.maybeTraceStateChange(logging.CongestionStateRecovery)

	if c.reno {
		c.congestionWindow = protocol.ByteCount(float64(c.congestionWindow) * renoBeta)
	} else {
		c.congestionWindow = c.cubic.CongestionWindowAfterPacketLoss(c.congestionWindow)
	}
	if minCwnd := c.minCongestionWindow(); c.congestionWindow < minCwnd {
		c.congestionWindow = minCwnd
	}
	c.slowStartThreshold = c.congestionWindow
	c.largestSentAtLastCutback = c.largestSentPacketNumber
	// reset packet count from congestion avoidance mode. We start
	// counting again when we're out of recovery.
	c.numAckedPackets = 0
}

// Called when we receive an ack. Normal TCP tracks how many packets one ack
// represents, but quic has a separate ack for each packet.
func (c *cubicSender) maybeIncreaseCwnd(
	_ protocol.PacketNumber,
	ackedBytes protocol.ByteCount,
	priorInFlight protocol.ByteCount,
	eventTime time.Time,
) {
	// Do not increase the congestion window unless the sender is close to using
	// the current window.
	if !c.isCwndLimited(priorInFlight) {
		c.cubic.OnApplicationLimited()
		c.maybeTraceStateChange(logging.CongestionStateApplicationLimited)
		return
	}
	if c.congestionWindow >= c.maxCongestionWindow() {
		return
	}
	if c.InSlowStart() {
		// Once a WAN transfer has enough data for several GSO batches,
		// slow the probe to at most 1/8 of delivered bytes. Otherwise an
		// initial token bucket can inflate cwnd long before HyStart sees
		// queueing, causing several consecutive loss epochs.
		if !c.reno && c.congestionWindow >= 64*c.maxDatagramSize && c.rttStats.MinRTT() >= 20*time.Millisecond {
			base := c.rttStats.MinRTT()
			if c.rttStats.SmoothedRTT() > base+base/6 {
				c.slowStartThreshold = c.congestionWindow
				c.maybeTraceStateChange(logging.CongestionStateCongestionAvoidance)
			} else {
				c.congestionWindow = min(c.maxCongestionWindow(), c.congestionWindow+ackedBytes/8)
			}
			return
		}
		// TCP slow start, exponential growth, increase by one for each ACK.
		c.congestionWindow += c.maxDatagramSize
		c.maybeTraceStateChange(logging.CongestionStateSlowStart)
		return
	}
	// Congestion avoidance
	c.maybeTraceStateChange(logging.CongestionStateCongestionAvoidance)
	if c.reno {
		// Classic Reno congestion avoidance.
		c.numAckedPackets++
		if c.numAckedPackets >= uint64(c.congestionWindow/c.maxDatagramSize) {
			c.congestionWindow += c.maxDatagramSize
			c.numAckedPackets = 0
		}
	} else {
		c.congestionWindow = min(c.maxCongestionWindow(), c.cubic.afterAck(ackedBytes, c.congestionWindow, c.rttStats.MinRTT(), eventTime, c.recoveryAlpha(priorInFlight, eventTime)))
	}
}

// On a delayed but steady path, repeated cutbacks can leave a small
// window below the demand of even a low-rate datagram flow. After exiting
// recovery allow the Reno estimate to grow by up to one MSS per window
// of newly acknowledged bytes. Never seed credit from a previous path.
func (c *cubicSender) recoveryAlpha(flight protocol.ByteCount, now time.Time) float32 {
	alpha := c.cubic.alpha()
	if c.reno || c.congestionWindow >= 12*c.maxDatagramSize || flight+c.maxDatagramSize < c.congestionWindow || c.burst.lastLoss.IsZero() {
		return alpha
	}
	rtt, latest := c.rttStats.SmoothedRTT(), c.rttStats.LatestRTT()
	age := now.Sub(c.burst.lastLoss)
	if rtt >= 150*time.Millisecond && latest >= rtt-rtt/16 && latest <= rtt+rtt/32 && age >= 0 && age <= min(time.Second, 4*rtt) {
		return max(alpha, 1)
	}
	return alpha
}

func (c *cubicSender) isCwndLimited(bytesInFlight protocol.ByteCount) bool {
	congestionWindow := c.GetCongestionWindow()
	if bytesInFlight >= congestionWindow {
		return true
	}
	availableBytes := congestionWindow - bytesInFlight
	slowStartLimited := c.InSlowStart() && bytesInFlight > congestionWindow/2
	return slowStartLimited || availableBytes <= maxBurstPackets*c.maxDatagramSize
}

// BandwidthEstimate returns the current bandwidth estimate
func (c *cubicSender) BandwidthEstimate() Bandwidth {
	srtt := c.rttStats.SmoothedRTT()
	if srtt == 0 {
		// If we haven't measured an rtt, the bandwidth estimate is unknown.
		return infBandwidth
	}
	return BandwidthFromDelta(c.GetCongestionWindow(), srtt)
}

// OnRetransmissionTimeout is called on an retransmission timeout
func (c *cubicSender) OnRetransmissionTimeout(packetsRetransmitted bool) {
	c.largestSentAtLastCutback = protocol.InvalidPacketNumber
	if !packetsRetransmitted {
		return
	}
	c.wan = wanPacing{}
	c.burst = burstRecovery{}
	c.hybridSlowStart.Restart()
	c.cubic.Reset()
	c.slowStartThreshold = c.congestionWindow / 2
	c.congestionWindow = c.minCongestionWindow()
}

// OnConnectionMigration is called when the connection is migrated (?)
func (c *cubicSender) OnConnectionMigration() {
	c.delivery = deliveryPacing{}
	c.wan = wanPacing{}
	c.burst = burstRecovery{}
	c.hybridSlowStart.Restart()
	c.largestSentPacketNumber = protocol.InvalidPacketNumber
	c.largestAckedPacketNumber = protocol.InvalidPacketNumber
	c.largestSentAtLastCutback = protocol.InvalidPacketNumber
	c.lastCutbackExitedSlowstart = false
	c.cubic.Reset()
	c.numAckedPackets = 0
	c.congestionWindow = c.initialCongestionWindow
	c.slowStartThreshold = c.initialMaxCongestionWindow
}

func (c *cubicSender) maybeTraceStateChange(new logging.CongestionState) {
	if c.tracer == nil || c.tracer.UpdatedCongestionState == nil || new == c.lastState {
		return
	}
	c.tracer.UpdatedCongestionState(new)
	c.lastState = new
}

func (c *cubicSender) SetMaxDatagramSize(s protocol.ByteCount) {
	if s < c.maxDatagramSize {
		panic(fmt.Sprintf("congestion BUG: decreased max datagram size from %d to %d", c.maxDatagramSize, s))
	}
	cwndIsMinCwnd := c.congestionWindow == c.minCongestionWindow()
	c.maxDatagramSize = s
	if cwndIsMinCwnd {
		c.congestionWindow = c.minCongestionWindow()
	}
	c.pacer.SetMaxDatagramSize(s)
}
