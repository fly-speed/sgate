"""One-way UDP sample for an explicitly configured test peer. No replies."""
import socket
import struct
import sys
import time

role, other, start = sys.argv[1:]
start = float(start)
count = 8192
port = 28447
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if role == "rx":
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
    s.bind(("", port))
    s.settimeout(.1)
    missing = bytearray(b"1"*count)
    while time.time() < start+14:
        try:
            data, addr = s.recvfrom(1500)
        except socket.timeout:
            continue
        if addr[0] != other or len(data) != 1200 or data[:8] != b"SGTRACE1":
            continue
        i, = struct.unpack("!I", data[8:12])
        if i < count:
            missing[i] = 48
    print(missing.decode())
elif role == "tx":
    s.connect((other, port))
    for i in range(count):
        time.sleep(max(0, start+i/720-time.time()))
        s.send(b"SGTRACE1"+struct.pack("!I", i)+bytes(1188))
