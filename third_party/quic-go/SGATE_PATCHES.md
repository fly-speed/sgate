# sgate local QUIC recovery extension

Base: github.com/quic-go/quic-go v0.54.0 (MIT; original LICENSE retained).

`Config.UseCubicCongestionControl` selects the existing upstream CUBIC sender.
The zero value retains upstream Reno. Both congestion controllers still reduce
the window after loss. The local CUBIC path also adjusts pacing on repeatedly
lossy short-RTT paths and tracks delivery on paths with minimum RTT >= 20 ms.

After a brief loss burst (at least three MTUs within 600 ms), the sender
waits for three loss-free smoothed RTTs for the full target. After 2.5
quiet RTTs, a partial probe up to half that target is allowed only when
smoothed RTT is at most 9/8 of minimum RTT. If smoothed RTT stays within 4/3
of minimum RTT, the congestion window is nearly full and normal recovery
has ended, growth may accelerate by up to one quarter of acknowledged
bytes per ACK. For a recovery target of at least 24 MTUs and smoothed RTT
within 9/8 of the minimum, the first half of the target allows up to
half the acknowledged bytes per ACK. This extra growth is bounded by the last clean measured
delivery rate times minimum RTT, capped at 48 MTUs. Normal CUBIC growth
and loss cutbacks still apply. ECN, migration and retransmission timeouts
invalidate the estimate. The helper and tests live in internal/congestion/
burst_recovery.go and burst_recovery_test.go.

`Config.CoalesceDatagrams` permits multiple already queued DATAGRAM frames in
one QUIC packet, within its current payload budget. It adds no batching delay
and preserves application datagram boundaries. A frame that fits an empty
packet remains queued when earlier frames consumed the available room. Zero
retains the original one-DATAGRAM-per-packet policy; only mesh enables it.

`Config.PacketReorderingThreshold` allows 3–64 packets (zero normalizes to 3).
It applies only to application 1-RTT packet-threshold detection. Initial and
Handshake spaces retain 3. The 9/8 RTT time threshold, PTO, ECN and wire format
are unchanged. sgate enables CUBIC and a threshold of 20 only for mesh QUIC,
based on observed short reordering; its client profile retains the default.
A larger threshold can delay packet-based recovery of real gaps; time-based
recovery remains active. See RFC 9002 section 6.1.1.

Tests cover configuration cloning/normalization/validation, actual controller
selection and loss response, reordering tolerance, real time-based loss, and
unchanged handshake/default behavior, DATAGRAM packet boundaries and queued
remainders. Upstream tests and license are retained.
SGATE_PATCHES.diff records the initial integration only; SGATE test files
are additional regression coverage.

For CUBIC paths with minimum RTT >= 20 ms and a 10–40 MTU congestion
window, the pacer can accumulate up to two additional MTUs of credit
(at most 7 ms of pacing budget) after running out of full-packet credit.
The nominal burst allowance is seven packets in this mode. Slow start,
loss recovery, small windows and Reno retain their prior behavior.
Both timer and ACK-driven sends use the same credit test. See
internal/congestion/wan_batch_test.go.

A dedicated mesh socket can opt into a wider receive batch via
MeshReadBatchSize(). Linux mesh readers request 32 slots to drain bursts
in fewer recvmmsg calls. Other sockets retain the default batch size.
The reader returns partial batches immediately without waiting to fill
the extra slots. See sys_conn_oob_test.go.

Above 40 MTUs in CUBIC congestion avoidance on WAN paths, a depleted
pacer can wait for up to five additional MTUs of credit (at most 5 ms).
This does not delay previously earned credit or apply in loss recovery.

For CUBIC transfers with minimum RTT >= 20 ms, wan_pacing.go estimates
the ACKed delivery rate over windows of at least 400 ms and three minimum
RTTs. After two consecutive samples of at least 800 KiB/s,
the pacer limits the normal CUBIC pacing
rate to 101.25% of the filtered estimate. This is a ceiling only. Samples
below that threshold, gaps over one second, retransmission timeouts with
retransmission and migration clear the estimate. A depleted large-window
bucket with this estimate can accumulate up to ten extra MTUs of credit
(at most 9 ms) for batched sends in congestion avoidance. Outside slow start,
if smoothed RTT exceeds 1.5 times the WAN minimum and the window
exceeds 40 MTUs, limit nominal batches to six packets even without loss.
In that state the pacing gain on the window-based rate drops from 125%
to 95% of the estimate. Recovery keeps its four-packet nominal limit. No wire format
or CUBIC loss cutback changes are required.
See internal/congestion/wan_pacing_test.go.

For a recent short loss burst, if the smoothed RTT is still elevated at
three quiet RTTs, retain the sample for up to six quiet RTTs (still subject
to the existing one-second gap and two-second sample age limits). At four
to six quiet RTTs with smoothed RTT at most 1.5 times the minimum and a
prior delivered BDP of at least 24 MTUs, permit an ACK-clocked probe to
75% of that BDP. The regular target still requires RTT within 4/3 of the
minimum. See TestBurstRecoveryWaitsForDelayedACKs.

When RTT has settled within 4/3 of the minimum, ACKs contributing to
recovery also count towards the next delivery sample. A complete new
sample retires the old loss episode. A new loss before that resets the
sampling interval. See TestBurstRecoveryRefreshesAfterCleanDelivery.

On WAN CUBIC paths, during slow start, cap pacing at 150% of ACKed
delivery measured over two minimum RTTs when the sample is at least
512 KiB/s. Limit nominal burst credit to 12 packets in large-window
congestion avoidance and 4 during recovery. Timer granularity can impose
a higher minimum. See TestWANStartupPaceAndBurst.

After a loss on a large-window WAN CUBIC path, the nominal burst cap
outside recovery starts at six packets. After at least eight quiet
smoothed RTTs and 500 ms, with smoothed RTT within 25% of the minimum,
the cap increases to eight. The pacing target still respects current
bucket capacity. Reserve one segment of headroom for timer overshoot,
targeting five segments (up to 5 ms extra) or seven (up to 7 ms extra)
respectively. A fresh delivery sample can retire the recovery target
before the quiet period ends. Use the later of the active loss time
and the retained loss cluster end when computing batch limits. A new
loss or elevated RTT reduces batching again. See TestWANBatchQuietRecovery.

During extended WAN slow start with both delivery estimates available,
a large window and an exhausted pacing bucket, allow up to 5 ms of
additional credit for a batch of up to six packets. Skip this wait
during recovery. See TestWANEstablishedStartupBatch.

Omit UDP_SEGMENT for a single datagram and only retry segmentation
errors for actual GSO writes. The connection loop arms its timer just
before waiting. Receive notifications track empty-to-nonempty transitions,
with a rearm after partial reads. Serialized stream writes reuse a
deadline timer and only signal deadline changes to pending writers.

When the sustained delivery reference from the last four seconds is
more than 5% above the filtered rate, follow positive delivery samples
halfway toward that reference, with at most 5% growth per interval.
The sender still requires actual delivery above the filter, and remains
subject to the window, pacing, and recovery checks. See
TestWANRateCatchupRequiresDelivery and TestWANDeepCutbackReplay.

Receive streams arm notifications only while a serialized reader waits.
The stream mutex covers arming and signaling for frames, cancellation,
deadline changes and shutdown. A single notification covers a burst.
Before a send pass, consume any outstanding send notification that an
immediate receive or pacing turn bypassed. Producers can still signal
after this point. See TestReceiveStreamNoIdleWakeup.

### Mesh DATAGRAM ACK pairing

After handshake confirmation, CoalesceDatagrams connections may piggyback
an ACK for two in-order 1-RTT packets whose ACK-eliciting frames are all
DATAGRAMs. Require at least 4 ms spacing and wait at most another 6 ms
(11 ms if the previous in-order DATAGRAM ACK was taken early by a
reverse send). Never extend the original ACK alarm. A timer ACK resets
the extra allowance. The third packet, gaps, ECN-CE,
control and stream traffic retain normal ACK scheduling. SentShortHeaderAck
distinguishes standalone ACKs from those combined with other frames.

### Mesh relay DATAGRAM handoff

Conn.SetDatagramHandoff lets a single waiting mesh reader delegate an
in-order frame when the receive queue is empty. The sole producer
releases the queue lock while the hook runs. Removal waits for an active
callback. The hook must never reenter QUIC or wait for readiness.
After a partial local TUN write, sgate commits the sequence, retains the
undelivered suffix and uses queue delivery to wake its regular reader.
See sgate_handoff_test.go and internal/vpn/mesh_inline_relay_test.go.

### Connection close notification

The connection loop uses the existing buffered send notification to wake
on close. The first close error remains authoritative even if notifications
coalesce. The loop checks the error at entry, on send wake and after the
pre-send drain. No change to the application close frame or retry policy.

### Borrowed receive payloads

The connection parser lends a capacity-limited DATAGRAM payload to the
synchronous handoff. Hooks must not mutate or retain the slice. The queue
copies a declined payload before packet reuse. The TUN partial-write path
copies only the unwritten suffix, and relay enqueues own their storage.
The regular ParseDatagramFrame API still returns independent bytes.

For dedicated connected Linux IPv4 mesh dialers, newConn can opt in
to a socket ECT(0) default. This requires ECN support enabled at the
socket layer and an unset TOS. Inline ECT(0) packets with no ancillary
data use sendto on amd64. The QUIC ECN state machine still chooses each
mark. Non-ECT, ECT(1), and control sends override the default explicitly.
Listeners and ordinary application sockets do not opt in.

On Linux amd64, meshdiag builds count inline mesh sendmsg and sendto attempts and
errors across sockets. These counters cover only the inline IPv4 path,
including retries. They do not measure delivery or network loss. Ordinary
builds inline the instrumentation as no-ops.

For coalesced DATAGRAM sends with pending stream or retransmission work,
admit the first fitting DATAGRAM and defer subsequent frames that would
leave less than 256 bytes. This preserves FIFO order and gives repairs
and route updates room without a separate wakeup or congestion bypass.

On dedicated connected IPv4 mesh dialers with the ECT(0) socket default,
16 consecutive unmarked inline packets trigger a one-time attempt to
restore IP_TOS to zero. Later probes use explicit ECN control messages.
The shared listener and QUIC ECN validation state are unchanged.

## Experimental mesh BBR

UseBBRCongestionControl selects a local BBRv1-style sender, taking precedence
over UseCubicCongestionControl. The zero value leaves selection unchanged.
The sender estimates delivered bandwidth over ten packet-timed rounds and
minimum RTT over ten seconds, with Startup, Drain, ProbeBW and ProbeRTT.
It uses the existing QUIC pacer and ACK/loss callbacks. Local delivery IDs
span all QUIC packet number spaces. Path migration starts a fresh model.
This is an experimental implementation, not Linux BBR parity. Application
limitation, loss recovery and probing are approximations. See scripts/mesh-cc
for test procedure and scope. Model reference:
https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control-00
