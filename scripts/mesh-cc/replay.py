"""Run under sudo on an isolated Linux lab host, with bench and lab.{key,pem} in cwd.
Each process owns a fresh network namespace. Only the two private TUN fds
are bridged. No host interface, firewall or global sysctl is modified.
"""
import ctypes
import fcntl
import heapq
import os
import random
import selectors
import socket
import struct
import subprocess
import sys
import time
import zlib


def endpoint(side, fd, mode, duration):
    bridge = socket.socket(fileno=fd)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x40000000) != 0:  # CLONE_NEWNET
        raise OSError(ctypes.get_errno(), "unshare")
    tun = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(tun, 0x400454ca, struct.pack("16sH", b"path0", 0x1001))
    subprocess.run(["ip", "addr", "add", "192.0.2.%d/30" % (side + 1), "dev", "path0"], check=True)
    subprocess.run(["ip", "link", "set", "path0", "mtu", "1450", "up"], check=True)
    socket.send_fds(bridge, [b"x"], [tun])
    os.close(tun)
    bridge.close()
    os.setgroups([])
    os.setgid(int(os.environ["SUDO_GID"]))
    os.setuid(int(os.environ["SUDO_UID"]))
    os.environ.update(SG_CC_ADDR="192.0.2.1:28447", SG_CC_ROLE=["rx", "tx"][side],
                      SG_CC_TIME=str(duration), SG_CC_MODE="bbr" if mode == "old" else mode)
    if mode in ("base8", "p4b", "p5"):
        os.environ.update(SG_CC_THRESHOLD="8", SG_CC_MODE="bbr")
    if mode.startswith("q"):
        os.environ.update(SG_CC_THRESHOLD=mode[1:], SG_CC_MODE="bbr")
    if side:
        time.sleep(.25)
    args = ["bench", "-test.run=^TestMeshCCLab$", "-test.timeout=45s"]
    if os.environ.get("SG_CC_PROFILE") == "1":
        args.append("-test.cpuprofile=%s-%d.pprof" % (mode, side))
    if os.environ.get("SG_CC_TRACE") == "1":
        args.append("-test.trace=%s-%d.trace" % (mode, side))
        os.execv("./diag-" + mode, args)
    if mode in ("p4b", "p5"):
        os.execv("./" + mode, args)
    os.execv("./baseline" if mode in ("old", "base8") else "./bench", args)


def trace(seed):
    # Fixed 256-packet cycle, 3 isolated drops and a 3-packet burst.
    rng = random.Random(seed)
    out = []
    for _ in range(128):
        k = rng.randrange(195, 246)
        out.extend([rng.randrange(4, 60), rng.randrange(65, 120),
                    rng.randrange(128, 190), k, k+1, k+2])
    return {256*(i//6)+x for i, x in enumerate(out)}


def run(mode, seed, duration, scenario=None):
    period = 32768
    mask = trace(seed)
    if len(sys.argv) > 2:
        with open(sys.argv[2], encoding="ascii") as src:
            bits = src.read().strip()
        assert bits and set(bits) <= {"0", "1"}
        period = len(bits)
        offset = (seed-7700)*period//3
        mask = {(i-offset) % period for i, bit in enumerate(bits) if bit == "1"}
    burst = sys.argv[3:] == ["burst"] or scenario == "burst"
    if scenario:
        print("CASE", scenario, flush=True)
    limit = .060 if scenario in ("finite", "mixed") else None
    overflow = reordered = 0
    peak = 0.
    print("BEGIN", mode, seed, flush=True)
    children, fds = [], []
    poll = selectors.DefaultSelector()
    try:
        for side in (0, 1):
            local, remote = socket.socketpair()
            with local, remote:
                children.append(subprocess.Popen(
                    [sys.executable, __file__, "child", str(side), str(remote.fileno()), mode, str(duration)],
                    pass_fds=(remote.fileno(),)))
                remote.close()
                fd, = socket.recv_fds(local, 1, 1)[1]
                fds.append(fd)
                poll.register(fd, selectors.EVENT_READ, side)
        next_at = [0., 0.]
        pending = []
        late_us = []
        audit = [] if os.environ.get("SG_CC_WIRE") == "1" else None
        seq = dropped = errors = 0
        anchor = None
        while any(p.poll() is None for p in children):
            now = time.monotonic()
            while pending and pending[0][0] <= now:
                due, dest, packet = heapq.heappop(pending)
                if os.environ.get("SG_CC_TRACE") == "1":
                    late_us.append((time.time_ns(), int((time.monotonic()-due)*1e6)))
                try:
                    os.write(dest, packet)
                    if audit is not None and dest == fds[0]:
                        audit.append((time.time_ns(), "delivered", *packet_id(packet)))
                except OSError:
                    errors += 1
            timeout = min(.02, max(0., pending[0][0]-time.monotonic())) if pending else .02
            for key, _ in poll.select(timeout):
                src = key.data
                pkt = os.read(key.fd, 65536)
                if audit is not None and src:
                    audit.append((time.time_ns(), "enter", *packet_id(pkt)))
                # The first 8 large packets are exempt to avoid handshake bias.
                if src and len(pkt) >= 1000:
                    seq += 1
                    if burst:
                        # Align the loss to the first sustained bulk flight.
                        if seq == 64:
                            anchor = time.monotonic()
                        if anchor and time.monotonic() >= anchor + 4 and dropped < 12:
                            if not dropped:
                                print("BURST", time.time(), seq, flush=True)
                            dropped += 1
                            continue
                    elif seq > 8 and (seq-9) % period in mask:
                        if audit is not None:
                            audit.append((time.time_ns(), "trace_drop", *packet_id(pkt)))
                        dropped += 1
                        continue
                now = time.monotonic()
                queued = max(0., next_at[src] - now)
                cost = len(pkt)*8/10000000
                if limit and queued + cost > limit:
                    if audit is not None and src:
                        audit.append((time.time_ns(), "queue_drop", *packet_id(pkt)))
                    overflow += 1
                    continue
                next_at[src] = now + queued + cost
                extra = 0.
                if src:
                    peak = max(peak, queued + cost)
                    if scenario == "mixed" and len(pkt) >= 1000 and seq % 20 == 0:
                        extra = .015
                        if audit is not None:
                            audit.append((time.time_ns(), "delay", *packet_id(pkt)))
                        reordered += 1
                heapq.heappush(pending, (next_at[src]+.090+extra, fds[1-src], pkt))
        if audit is not None:
            for item in audit:
                print("WIRE", *item)
        if late_us:
            print("BRIDGE", len(late_us), sorted(x[1] for x in late_us)[len(late_us)*99//100], max(late_us, key=lambda x:x[1]), flush=True)
        if scenario:
            print("QUEUE", overflow, reordered, round(peak*1000, 2), flush=True)
        print("TRACE", mode, seed, seq, dropped, errors, [p.returncode for p in children], flush=True)
    finally:
        for p in children:
            if p.poll() is None:
                p.kill()
            p.wait()
        for fd in fds:
            os.close(fd)
        poll.close()


def packet_id(packet):
    # Private path0 carries IPv4 UDP. Record no payload.
    data = packet[(packet[0] & 15)*4+8:]
    return zlib.crc32(data), len(data)


if __name__ == "__main__":
    if sys.argv[1] == "child":
        endpoint(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], int(sys.argv[5]))
    elif sys.argv[3:] in (["mesh-quad"], ["mesh-quad-reverse"]):
        os.environ.update(SG_CC_DETAIL="1", SG_CC_MESH_SOCKET="1")
        modes = ("base8", "p4b", "p5", "q8")
        for i in range(3):
            for j, scene in enumerate(("finite", "mixed")):
                k = (i+j*2) % len(modes)
                order = modes[k:] + modes[:k]
                if sys.argv[3].endswith("-reverse"):
                    order = order[::-1]
                for mode in order:
                    run(mode, 7700+i, int(sys.argv[1]), scene)
    elif sys.argv[3:] in (["mesh-wire-p5"], ["mesh-wire-new"]):
        os.environ.update(SG_CC_DETAIL="1", SG_CC_MESH_SOCKET="1", SG_CC_TRACE="1", SG_CC_WIRE="1")
        run("p5" if sys.argv[3].endswith("-p5") else "q8", 7702, int(sys.argv[1]), "mixed")
    elif sys.argv[3:] in (["wire-base"], ["wire-new"], ["wire-p4b"]):
        os.environ.update(SG_CC_DETAIL="1", SG_CC_TRACE="1", SG_CC_WIRE="1")
        mode = {"wire-base": "base8", "wire-new": "q8", "wire-p4b": "p4b"}[sys.argv[3]]
        run(mode, 7702, int(sys.argv[1]), "mixed")
    elif sys.argv[3:] in (["trace-base"], ["trace-new"]):
        os.environ.update(SG_CC_DETAIL="1", SG_CC_TRACE="1")
        run("base8" if sys.argv[3] == "trace-base" else "q8", 7702, int(sys.argv[1]), "finite")
    elif sys.argv[3:] in (["profile"], ["profile-new"]):
        os.environ.update(SG_CC_DETAIL="1", SG_CC_PROFILE="1")
        run("base8" if sys.argv[3] == "profile" else "q8", 7701, int(sys.argv[1]), "finite")
    elif sys.argv[3:] == ["queue-triples"]:
        os.environ["SG_CC_DETAIL"] = "1"
        for i in range(3):
            for scenario, modes in (("finite", ("base8", "p4b", "q8")),
                                    ("mixed", ("q8", "p4b", "base8"))):
                for mode in modes[i:] + modes[:i]:
                    run(mode, 7700+i, int(sys.argv[1]), scenario)
    elif sys.argv[3:] in (["p1"], ["queue-pairs"]):
        os.environ["SG_CC_DETAIL"] = "1"
        scenarios = ("finite", "mixed", "burst", "loss")
        if sys.argv[3] == "queue-pairs":
            scenarios = scenarios[:2]
        for i in range(3):
            for j, scenario in enumerate(scenarios):
                for mode in (("base8", "q8") if (i+j)%2 == 0 else ("q8", "base8")):
                    run(mode, 7700+i, int(sys.argv[1]), scenario)
    else:
        groups = ("cubic bbr tcp", "tcp cubic bbr", "bbr tcp cubic")
        if sys.argv[3:] == ["phase2"]:
            groups = ("old bbr tcp", "tcp old bbr", "bbr tcp old")
        elif sys.argv[3:] == ["burst"]:
            os.environ["SG_CC_DETAIL"] = "1"
            groups = ("q20 q3 tcp q8", "tcp q20 q8 q3", "q3 q8 tcp q20")
        elif sys.argv[3:] == ["p0"]:
            os.environ["SG_CC_DETAIL"] = "1"
            groups = ("q20 q3 tcp q5 q8", "q5 q8 q20 tcp q3", "tcp q3 q8 q5 q20")
        elif sys.argv[3:] == ["smoke"]:
            groups = ("bbr",)
        for i, group in enumerate(groups):
            for m in group.split():
                run(m, 7700+i, int(sys.argv[1]))
