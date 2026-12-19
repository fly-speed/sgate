#!/usr/bin/env bash
# Build with go test -c -o vpn.test ./internal/vpn on Linux.
# Run sudo unshare -n bash scripts/mesh-tun-lab.sh ./vpn.test DUT_CPU OTHER_CPU
# For comparable route-switch trials, also set SGATE_LAB_FAULTS=alternate,
# SGATE_LAB_DRAIN=1, SGATE_LAB_CREDIT=1 and SGATE_LAB_FIXED_ALARM=1.
# This injects one quality alarm at ~7.45s, never a route. Check FIXED_ALARM,
# PATH and SETTLE in the output. Omit FIXED_ALARM for natural convergence.
set -euo pipefail
test "$#" = 3
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
[[ $2 =~ ^[0-9]+$ && $3 =~ ^[0-9]+$ && $2 != "$3" ]]
bin=$(realpath "$1")
work=$(mktemp -d)
trap 'cd /; rm -rf -- "$work"' EXIT
cd "$work"
export SGATE_MESH_TUN_LAB=1 GOMAXPROCS=1
opts=(-test.run '^TestMeshRealTUNLab$' -test.timeout=45s -test.v)
if [[ ${SGATE_LAB_FAULTS:-0} == alternate ]]; then
    opts=(-test.run '^TestMeshRealTUNLab$' -test.timeout=110s -test.v)
fi
SGATE_LAB_ROLE=setup "$bin" "${opts[@]}" | tee setup.log
grep -q '^--- PASS: TestMeshRealTUNLab' setup.log
ip link set lo up
tc qdisc add dev lo root handle 1: prio bands 3 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1
tc qdisc add dev lo parent 1:1 handle 10: netem delay 38ms
tc qdisc add dev lo parent 1:2 handle 20: netem delay 11ms
# Only 2→3 dials 18003, only 1→2 dials 18002. Impair the
# initially selected 1→2 edge while the alternate path stays at 38 ms.
if [[ ${SGATE_LAB_FAULTS:-0} == alternate ]]; then
    tc qdisc change dev lo parent 1:1 handle 10: netem delay 11ms
    tc qdisc add dev lo parent 1:3 handle 30: netem delay 38ms
    for field in sport dport; do
        tc filter add dev lo parent 1: protocol ip u32 match ip "$field" 18003 0xffff flowid 1:3
    done
fi
for field in sport dport; do
    tc filter add dev lo parent 1: protocol ip u32 match ip "$field" 18002 0xffff flowid 1:1
done
echo $(( $(date +%s%3N) + 4000 )) > start
SGATE_LAB_ROLE=dut taskset -c "$2" python3 -c '
import ctypes, os, sys
if ctypes.CDLL(None).prctl(29, 2000000, 0, 0, 0):
    raise OSError("PR_SET_TIMERSLACK")
os.execv(sys.argv[1], sys.argv[1:])
' "$bin" "${opts[@]}" &
pid=$!
fault_pid=
# Isolated loopback only. Repeat wall-clock interruptions, never random loss.
# The interruptions are fixed, the QUIC packets in flight can differ.
if [[ ${SGATE_LAB_FAULTS:-0} == 1 || ${SGATE_LAB_FAULTS:-0} == shared || ${SGATE_LAB_FAULTS:-0} == alternate ]]; then
    python3 - <<'PYFAULT' &
import os, subprocess, time
start = int(open("start").read())/1000
events = [(5000, 108, 0), (5400, 108, 100), (5540, 108, 0),
                        (6100, 108, 100), (6210, 108, 0), (7300, 38, 0),
                        (9100, 38, 100), (9330, 38, 0)]
if os.environ.get("SGATE_LAB_FAULTS") == "shared":
    # Both adjacencies of node 2 use band 1. Apply a fixed delay step
    # and short cuts to the whole band, with a ten-second recovery.
    events = [(5000, 112, 0)]
    for at in range(6000, 20000, 500):
        events.extend([(at,112,100), (at+18,112,0)])
    events.append((20000,38,0))
if os.environ.get("SGATE_LAB_FAULTS") == "alternate":
    events = [(5000,112,0), (5350,112,100), (5410,112,0),
              (5800,112,100), (5880,112,0), (6500,112,100),
              (6680,112,0), (15000,11,0)]
for ms, delay, loss in events:
    time.sleep(max(0, start + ms/1000 - time.time()))
    subprocess.run(["tc","qdisc","change","dev","lo","parent","1:1","handle","10:",
                    "netem","delay",str(delay)+"ms","loss",str(loss)+"%"],check=True)
    print("LAB fault",ms,delay,loss,round((time.time()-start)*1000),flush=True)
PYFAULT
    fault_pid=$!
fi
sleep 0.45
status=0
SGATE_LAB_ROLE=other taskset -c "$3" "$bin" "${opts[@]}" || status=1
wait "$pid" || status=1
if [[ -n $fault_pid ]]; then wait "$fault_pid" || status=1; fi
exit "$status"
