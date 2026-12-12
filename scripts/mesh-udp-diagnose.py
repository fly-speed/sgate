#!/usr/bin/env python3
"""Passively match encrypted mesh UDP payload digests across SSH nodes.

No VPN credentials, TLS secrets, payload files, configuration changes, or fault
injection. Requires tcpdump and passwordless sudo for python3 on selected nodes.
"""
import argparse
import collections
import hashlib
import gzip
import io
import inspect
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time


class PcapStream:
    def __init__(self):
        self.buffer = bytearray()
        self.endian = None
        self.linktype = None

    def feed(self, chunk):
        self.buffer.extend(chunk)
        if self.endian is None:
            if len(self.buffer) < 24:
                return
            magic = bytes(self.buffer[:4])
            if magic not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'):
                raise ValueError('unsupported pcap format')
            self.endian = '<' if magic == b'\xd4\xc3\xb2\xa1' else '>'
            self.linktype = struct.unpack(self.endian + 'I', self.buffer[20:24])[0]
            if self.linktype != 1:
                raise ValueError('Ethernet capture required')
            del self.buffer[:24]
        while len(self.buffer) >= 16:
            sec, usec, captured, wire = struct.unpack(self.endian + 'IIII', self.buffer[:16])
            if captured > 1048576 or usec >= 1000000:
                raise ValueError('invalid pcap record')
            if len(self.buffer) < 16 + captured:
                return
            frame = bytes(self.buffer[16:16 + captured])
            del self.buffer[:16 + captured]
            yield sec * 1000000000 + usec * 1000, frame, wire


def decode_packet(frame, wire_length):
    if len(frame) < 14:
        return {'type': 'truncated'}
    offset = 14
    ether = struct.unpack('!H', frame[12:14])[0]
    while ether in (0x8100, 0x88a8):
        if len(frame) < offset + 4:
            return {'type': 'truncated'}
        ether = struct.unpack('!H', frame[offset + 2:offset + 4])[0]
        offset += 4
    if ether != 0x800:
        return None
    ip = frame[offset:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return {'type': 'truncated'}
    ihl = (ip[0] & 15) * 4
    if ihl < 20 or len(ip) < ihl + 8:
        return {'type': 'truncated'}
    if ip[9] != 17:
        return None
    if struct.unpack('!H', ip[6:8])[0] & 0x3fff:
        return {'type': 'fragmented_outer'}
    total = struct.unpack('!H', ip[2:4])[0]
    sport, dport, length = struct.unpack('!HHH', ip[ihl:ihl + 6])
    if length < 8 or total != ihl + length or len(ip) < total or len(frame) != wire_length:
        return {'type': 'offload_or_truncated'}
    # Persist only a digest; never return encrypted payload or decoded contents.
    return {'type': 'udp', 'src': socket.inet_ntoa(ip[12:16]),
            'dst': socket.inet_ntoa(ip[16:20]), 'sport': sport, 'dport': dport,
            'length': length - 8,
            'sha256': hashlib.sha256(ip[ihl + 8:total]).hexdigest()}


def capture(params):
    stopping = False

    def stop(signum, frame):
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)
    started = time.monotonic()

    fd, capture_file = tempfile.mkstemp(prefix='sgate-mesh-diag-', suffix='.jsonl.gz')
    raw_file = os.fdopen(fd, 'wb')
    compressed = gzip.GzipFile(fileobj=raw_file, mode='wb', compresslevel=1)
    spool = io.TextIOWrapper(compressed, encoding='utf-8')
    counts = {}
    next_status = started + 5
    records = 0

    def emit(row):
        row['node'] = params['node']
        counts[row['type']] = counts.get(row['type'], 0) + 1
        spool.write(json.dumps(row) + '\n')
        if row['type'] in ('start', 'ready', 'capture_error'):
            print(json.dumps(row), flush=True)

    expr = '(' + ' or '.join('host ' + p for p in params['peers']) + ') and udp and (port 8447 or port 8448)'
    err = tempfile.TemporaryFile()
    proc = subprocess.Popen(['tcpdump', '-i', params['interface'], '-p', '-n', '-U', '-B', '8192',
                             '-s', '0', '-w', '-', expr], stdout=subprocess.PIPE,
                            stderr=err, bufsize=0)
    reader = PcapStream()
    ready = False
    fatal = False
    emit({'type': 'start', 'timestamp_ns': time.time_ns(), 'pid': proc.pid, 'capture_file': capture_file})
    try:
        while not stopping and time.monotonic() - started < params['duration']:
            if time.monotonic() >= next_status:
                spool.flush()
                print(json.dumps({'type': 'status', 'node': params['node'], 'timestamp_ns': time.time_ns(), 'counts': counts}), flush=True)
                next_status = time.monotonic() + 5
            readable, _, _ = select.select([proc.stdout], [], [], 1)
            if not readable:
                continue
            chunk = os.read(proc.stdout.fileno(), 65536)
            if not chunk:
                break
            for timestamp, frame, wire in reader.feed(chunk):
                if not ready:
                    ready = True
                    emit({'type': 'ready', 'timestamp_ns': timestamp})
                row = decode_packet(frame, wire)
                if row is not None:
                    row['timestamp_ns'] = timestamp
                    emit(row)
                    records += 1
                    if records >= params.get('max_records', 250000):
                        fatal = True
                        emit({'type': 'capture_error', 'error_class': 'RecordLimit'})
                        stopping = True
                        break
    except Exception as exc:
        fatal = True
        emit({'type': 'capture_error', 'error_class': type(exc).__name__})
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        err.seek(0)
        text = err.read().decode(errors='replace')
        dropped = re.findall(r'(\d+) packets dropped by kernel', text)
        finish = {'type': 'finish', 'timestamp_ns': time.time_ns(),
                  'duration_seconds': time.monotonic() - started,
                  'kernel_drops': int(dropped[-1]) if dropped else None,
                  'returncode': proc.returncode, 'fatal': fatal}
        emit(finish)
        spool.close()
        raw_file.close()
        finish.update({'capture_file': capture_file, 'capture_bytes': os.stat(capture_file).st_size})
        print(json.dumps(finish), flush=True)
        err.close()


def correlate(nodes, rows, pairs, guard_seconds=5):
    report = []
    for a, b in pairs:
        for src, dst in ((a, b), (b, a)):
            tx = [r for r in rows[src] if r.get('type') == 'udp' and r['dst'] == nodes[dst]['public_ip']]
            rx = [r for r in rows[dst] if r.get('type') == 'udp' and r['src'] == nodes[src]['public_ip']]
            bounds = []
            clean = True
            for n in (src, dst):
                ready = next((r for r in rows[n] if r['type'] == 'ready'), None)
                finish = next((r for r in reversed(rows[n]) if r['type'] == 'finish'), None)
                clean &= bool(ready and finish and not finish['fatal'] and finish['kernel_drops'] == 0 and finish['returncode'] == 0)
                clean &= not any(r['type'] in ('fragmented_outer', 'offload_or_truncated', 'truncated', 'capture_error') for r in rows[n])
                if ready and finish:
                    bounds.append((ready['timestamp_ns'], finish['timestamp_ns']))
            if len(bounds) != 2:
                report.append({'direction': src + '->' + dst, 'verdict': 'incomplete_capture'})
                continue
            start = max(v[0] for v in bounds) + guard_seconds * 1000000000
            end = min(v[1] for v in bounds) - guard_seconds * 1000000000
            clean &= end > start
            received = collections.Counter(r['sha256'] for r in rx)
            missing = []
            matched = 0
            for r in tx:
                if not start <= r['timestamp_ns'] <= end:
                    continue
                if received[r['sha256']]:
                    received[r['sha256']] -= 1
                    matched += 1
                else:
                    missing.append(r)
            verdict = 'incomplete_capture' if not clean else ('missing_between_host_capture_points' if missing else ('no_network_loss_observed' if matched else 'insufficient_traffic'))
            report.append({'direction': src + '->' + dst, 'verdict': verdict,
                           'start_ns': start, 'end_ns': end, 'matched': matched, 'missing': missing})
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--node', action='append', required=True, metavar='NAME=USER@HOST')
    parser.add_argument('--pair', action='append', required=True, metavar='NAME:NAME')
    parser.add_argument('--duration', type=int, default=1200)
    parser.add_argument('--interface', default='eth0')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--fetch-kib', type=int, default=16, help='per-node retrieval limit after capture, KiB/s')
    parser.add_argument('--max-records', type=int, default=250000)
    args = parser.parse_args()
    if not 1 <= args.fetch_kib <= 1024 or not 1000 <= args.max_records <= 2000000:
        parser.error('invalid retrieval limit or record bound')
    if not 15 <= args.duration <= 86400 or not re.fullmatch(r'[A-Za-z0-9_.-]{1,32}', args.interface):
        parser.error('invalid duration or interface')
    nodes = {}
    for value in args.node:
        name, address = value.split('=', 1)
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name) or not re.fullmatch(r'(?:[A-Za-z0-9_.-]+@)?[A-Za-z0-9][A-Za-z0-9_.-]*', address):
            parser.error('invalid node')
        public = str(ipaddress.IPv4Address(socket.gethostbyname(address.rsplit('@', 1)[-1])))
        if name in nodes or any(n['public_ip'] == public for n in nodes.values()):
            parser.error('duplicate node or address')
        nodes[name] = {'ssh': address, 'public_ip': public}
    pairs = [tuple(p.split(':')) for p in args.pair]
    if any(len(p) != 2 or p[0] == p[1] or any(n not in nodes for n in p) for p in pairs):
        parser.error('invalid pair')
    if any(not any(n in p for p in pairs) for n in nodes):
        parser.error('unpaired node')
    args.output.mkdir(parents=True, exist_ok=False, mode=0o700)
    program = '\n'.join(['import os,json,struct,socket,hashlib,gzip,io,select,signal,subprocess,tempfile,time,re',
                         inspect.getsource(PcapStream), inspect.getsource(decode_packet), inspect.getsource(capture)])
    processes, readers, rows, returncodes = {}, [], {n: [] for n in nodes}, {}

    def read(node, proc):
        path = args.output / (node + '.jsonl')
        with path.open('x') as output:
            path.chmod(0o600)
            for line in proc.stdout:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                rows[node].append(row)
                output.write(json.dumps(row) + '\n')
                output.flush()

    try:
        for n, cfg in nodes.items():
            params = {'node': n, 'interface': args.interface, 'duration': args.duration, 'max_records': args.max_records,
                      'peers': sorted({nodes[v]['public_ip'] for p in pairs if n in p for v in p if v != n})}
            source = program + '\ncapture(' + repr(params) + ')\n'
            compile(source, 'remote-capture', 'exec')
            err = (args.output / (n + '.ssh-stderr')).open('x')
            proc = subprocess.Popen(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
                                     '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3',
                                     cfg['ssh'], 'sudo -n python3 -u -'], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=err, text=True, bufsize=1)
            err.close()
            processes[n] = proc
            proc.stdin.write(source)
            proc.stdin.close()
            thread = threading.Thread(target=read, args=(n, proc))
            thread.start()
            readers.append(thread)
        for n, proc in processes.items():
            returncodes[n] = proc.wait(timeout=args.duration + 60)
    finally:
        for proc in processes.values():
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        for reader in readers:
            reader.join(timeout=15)
    # Only small status records cross SSH during capture. Retrieve compressed
    # evidence afterwards, at a bounded rate so diagnosis cannot amplify a busy
    # VPN flow into a competing management transfer.
    for n in nodes:
        finish = next((r for r in reversed(rows[n]) if r['type'] == 'finish'), None)
        if not finish or not re.fullmatch(r'/tmp/sgate-mesh-diag-[a-z0-9_]{8,64}\.jsonl\.gz', finish.get('capture_file', '')):
            continue
        source = """import os,re,sys,time,stat
path=CAPTURE_FILE
assert re.fullmatch(r'/tmp/sgate-mesh-diag-[a-z0-9_]{8,64}\\.jsonl\\.gz',path)
st=os.lstat(path);assert stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_size<=134217728
started=time.monotonic();sent=0
with open(path,'rb') as f:
 while True:
  chunk=f.read(8192)
  if not chunk:break
  sys.stdout.buffer.write(chunk);sys.stdout.buffer.flush();sent+=len(chunk)
  time.sleep(max(0,sent/RATE-(time.monotonic()-started)))
"""
        source = 'CAPTURE_FILE=' + repr(finish['capture_file']) + '\nRATE=' + repr(args.fetch_kib * 1024) + '\n' + source
        path = args.output / (n + '.jsonl.gz')
        with path.open('xb') as output:
            path.chmod(0o600)
            proc = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
                                   nodes[n]['ssh'], 'sudo -n python3 -'], input=source.encode(),
                                  stdout=output, stderr=subprocess.PIPE,
                                  timeout=finish.get('capture_bytes', 0)/(args.fetch_kib*1024)+60)
        if proc.returncode:
            raise RuntimeError('capture retrieval failed for ' + n)
        with gzip.open(path, 'rt') as evidence:
            full = [json.loads(line) for line in evidence]
        if not full or full[-1]['type'] != 'finish' or full[-1]['timestamp_ns'] != finish['timestamp_ns']:
            raise RuntimeError('incomplete evidence for ' + n)
        rows[n] = full
        # Keep the root-only spool as recoverable evidence if interrupted;
        # remove only after verified local retrieval.
        cleanup = 'import os,re; p=' + repr(finish['capture_file']) + ";assert re.fullmatch(r'/tmp/sgate-mesh-diag-[a-z0-9_]{8,64}\\.jsonl\\.gz',p);os.unlink(p)"
        done = subprocess.run(['ssh', '-o', 'BatchMode=yes', nodes[n]['ssh'], 'sudo -n python3 -'],
                              input=cleanup.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        if done.returncode:
            raise RuntimeError('capture spool cleanup failed for ' + n)
    report = {'nodes': nodes, 'ssh_returncodes': returncodes, 'pairs': correlate(nodes, rows, pairs)}
    path = args.output / 'report.json'
    path.write_text(json.dumps(report, indent=2))
    path.chmod(0o600)
    print(json.dumps({'report': str(path), 'ssh_returncodes': returncodes, 'pairs': [dict({k: v for k, v in item.items() if k != 'missing'}, missing_count=len(item.get('missing', []))) for item in report['pairs']]}, indent=2))
    if any(v != 0 for v in returncodes.values()) or any(p['verdict'] in ('incomplete_capture', 'insufficient_traffic') for p in report['pairs']):
        raise SystemExit(2)


if __name__ == '__main__':
    main()
