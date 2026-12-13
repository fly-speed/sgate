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
bytes per ACK. This extra growth is bounded by the last clean measured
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
