#!/usr/bin/env python3
"""Read Linux sgate process CPU, scheduler and I/O deltas without syscall tracing.

Example: python3 scripts/mesh-cpu-sample.py $(pgrep -xo sgate-server) --count 60
CPU percentages use one logical CPU. schedstat reports Linux thread slices,
not Go goroutine activations. Missing or replaced threads invalidate slice data
for the interval. Process CPU still covers all threads.
"""
import argparse
import json
import os
from pathlib import Path
import time


def stat(path):
    # comm can contain spaces and closing parentheses.
    fields = (path / 'stat').read_text().rsplit(')', 1)[1].split()
    return tuple(int(fields[i - 3]) for i in (22, 14, 15))


def host_counters(root=Path('/proc')):
    # Host-wide context only. Never charge other tasks' softirqs to sgate.
    result = {}
    try:
        rows = [line.split() for line in (root / 'net/softnet_stat').read_text().splitlines()]
        if rows and all(len(row) >= 3 for row in rows):
            for i, key in enumerate(('processed', 'dropped', 'time_squeeze')):
                result[key] = sum(int(row[i], 16) for row in rows)
    except (OSError, ValueError):
        pass
    try:
        cpu = (root / 'stat').read_text().splitlines()[0].split()
        if len(cpu) >= 9 and cpu[0] == 'cpu':
            result['softirq_ticks'] = int(cpu[7])
            result['steal_ticks'] = int(cpu[8])
    except (OSError, IndexError, ValueError):
        pass
    return result


def snapshot(path, host=False):
    now = time.monotonic_ns()
    identity, user, system = stat(path)
    tasks = {}
    for task in (path / 'task').iterdir():
        try:
            tid = (task.name, stat(task)[0])
            tasks[tid] = tuple(map(int, (task / 'schedstat').read_text().split()))
        except (FileNotFoundError, ProcessLookupError):
            continue
    try:
        io = {k: int(v) for k, v in (line.split(':') for line in
                                     (path / 'io').read_text().splitlines())}
    except PermissionError:
        io = {}
    if stat(path)[0] != identity:
        raise RuntimeError('process changed during snapshot')
    return now, identity, user, system, tasks, io, host_counters() if host else {}


def interval(a, b, hz):
    if a[1] != b[1]:
        raise RuntimeError('process replaced')
    seconds = (b[0] - a[0]) / 1e9
    if seconds <= 0:
        raise ValueError('nonpositive interval')
    out = {'seconds': round(seconds, 5)}
    if len(a) > 6 and len(b) > 6 and a[6] and b[6]:
        out['host'] = {k: v - a[6][k] for k, v in b[6].items()
                       if k in a[6] and v >= a[6][k]}
        out['host']['hz'] = hz
    for i, key in ((2, 'user_pct'), (3, 'kernel_pct')):
        out[key] = round((b[i] - a[i]) * 100 / hz / seconds, 4)
    for key in ('syscr', 'syscw'):
        if key in a[5] and key in b[5]:
            out[key] = b[5][key] - a[5][key]
    out['threads_changed'] = a[4].keys() != b[4].keys()
    if not out['threads_changed'] and a[4]:
        run, wait, slices = (sum(b[4][t][i] - v[i] for t, v in a[4].items())
                             for i in range(3))
        if slices > 0 and min(run, wait) >= 0:
            out['slices_s'] = round(slices / seconds, 2)
            out['run_us_per_slice'] = round(run / slices / 1000, 3)
            out['wait_us_per_slice'] = round(wait / slices / 1000, 3)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pid', type=int)
    parser.add_argument('--count', type=int, default=1)
    parser.add_argument('--host', action='store_true',
                        help='include host-wide softnet, softirq and CPU steal counters')
    parser.add_argument('--seconds', type=int, default=10)
    parser.add_argument('--start', type=int, help='Unix time for first snapshot')
    args = parser.parse_args()
    if min(args.pid, args.count, args.seconds) < 1:
        parser.error('pid, count and seconds must be positive')
    path = Path('/proc') / str(args.pid)
    hz = os.sysconf('SC_CLK_TCK')
    if args.start is not None:
        delay = args.start - time.time()
        if delay < 0:
            parser.error('start time already passed')
        time.sleep(delay)
    prev = snapshot(path, args.host)
    origin = prev[0]
    for n in range(1, args.count + 1):
        time.sleep(max(0, n * args.seconds - (time.monotonic_ns() - origin) / 1e9))
        cur = snapshot(path, args.host)
        data = interval(prev, cur, hz)
        data['elapsed_s'] = round((cur[0] - origin) / 1e9, 4)
        print(json.dumps(data), flush=True)
        prev = cur


if __name__ == '__main__':
    main()
