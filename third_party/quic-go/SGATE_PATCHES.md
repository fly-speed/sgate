# sgate local QUIC recovery extension

Base: github.com/quic-go/quic-go v0.54.0 (MIT; original LICENSE retained).

`Config.UseCubicCongestionControl` selects the existing upstream CUBIC sender.
The zero value retains upstream Reno. Both congestion controllers still reduce
the window after loss; no congestion algorithm implementation is modified.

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
SGATE_PATCHES.diff records changes to upstream source files; SGATE test files
are additional regression coverage.
