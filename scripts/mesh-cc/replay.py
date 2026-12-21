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
    if side:
        time.sleep(.25)
    os.execv("./baseline" if mode == "old" else "./bench", ["bench", "-test.run=^TestMeshCCLab$", "-test.timeout=45s"])


def trace(seed):
    # Fixed 256-packet cycle, 3 isolated drops and a 3-packet burst.
    rng = random.Random(seed)
    out = []
    for _ in range(128):
        k = rng.randrange(195, 246)
        out.extend([rng.randrange(4, 60), rng.randrange(65, 120),
                    rng.randrange(128, 190), k, k+1, k+2])
    return {256*(i//6)+x for i, x in enumerate(out)}


def run(mode, seed, duration):
    period = 32768
    mask = trace(seed)
    if len(sys.argv) > 2:
        with open(sys.argv[2], encoding="ascii") as src:
            bits = src.read().strip()
        assert bits and set(bits) <= {"0", "1"}
        period = len(bits)
        offset = (seed-7700)*period//3
        mask = {(i-offset) % period for i, bit in enumerate(bits) if bit == "1"}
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
        seq = dropped = errors = 0
        while any(p.poll() is None for p in children):
            now = time.monotonic()
            while pending and pending[0][0] <= now:
                _, dest, packet = heapq.heappop(pending)
                try:
                    os.write(dest, packet)
                except OSError:
                    errors += 1
            timeout = min(.02, max(0., pending[0][0]-time.monotonic())) if pending else .02
            for key, _ in poll.select(timeout):
                src = key.data
                pkt = os.read(key.fd, 65536)
                # The first 8 large packets are exempt to avoid handshake bias.
                if src and len(pkt) >= 1000:
                    seq += 1
                    if seq > 8 and (seq-9) % period in mask:
                        dropped += 1
                        continue
                next_at[src] = max(next_at[src], time.monotonic()) + len(pkt)*8/10000000
                heapq.heappush(pending, (next_at[src]+.090, fds[1-src], pkt))
        print("TRACE", mode, seed, seq, dropped, errors, [p.returncode for p in children], flush=True)
    finally:
        for p in children:
            if p.poll() is None:
                p.kill()
            p.wait()
        for fd in fds:
            os.close(fd)
        poll.close()


if __name__ == "__main__":
    if sys.argv[1] == "child":
        endpoint(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], int(sys.argv[5]))
    else:
        groups = ("cubic bbr tcp", "tcp cubic bbr", "bbr tcp cubic")
        if sys.argv[3:] == ["phase2"]:
            groups = ("old bbr tcp", "tcp old bbr", "bbr tcp old")
        elif sys.argv[3:] == ["smoke"]:
            groups = ("bbr",)
        for i, group in enumerate(groups):
            for m in group.split():
                run(m, 7700+i, int(sys.argv[1]))
