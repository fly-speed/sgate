#!/usr/bin/env python3
"""Measure an existing HTTP-over-VPN download without restarting either endpoint.

Requires key-based SSH. The server downloads to /dev/null; only the local JSON
report is written. Compare CPU seconds/GiB, not CPU percent alone.
"""
import argparse
import json
from pathlib import Path
import re
import shlex
import subprocess
import time


def ssh(host, command):
    return subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, command],
        text=True, capture_output=True, check=True,
    ).stdout


def snapshot(host, process="sgate-client", tun_device="sgate0", irq_threads=()):
    source = "process=" + repr(process) + "\ntun_device=" + repr(tun_device) + "\nirq_threads=" + repr(tuple(irq_threads)) + "\n" + """import json,os,pathlib,re,subprocess
pids=subprocess.check_output(['pgrep','-x',process]).split()
if len(pids)!=1: raise RuntimeError('expected exactly one '+process+' process')
pid=int(pids[0])
def ticks(pid):
 s=pathlib.Path('/proc/%s/stat'%pid).read_text().rpartition(') ')[2].split()
 return int(s[11])+int(s[12])
workers=[]
irq_pids=[]
for name in irq_threads:
 found=subprocess.run(['pgrep','-x',re.escape(name)],capture_output=True,text=True)
 if found.returncode != 0: raise RuntimeError('expected IRQ thread '+name)
 irq_pids.extend(map(int,found.stdout.split()))
irq_pids=sorted(set(irq_pids))
if process=='sgate-server':
 pattern=re.escape('napi/'+tun_device+'-')+'.*'
 found=subprocess.run(['pgrep','-x',pattern],capture_output=True,text=True)
 if found.returncode not in (0,1): raise RuntimeError('cannot enumerate TUN kernel workers')
 workers=sorted(map(int,found.stdout.split()))
cpu=list(map(int,pathlib.Path('/proc/stat').read_text().splitlines()[0].split()[1:]))
print(json.dumps(dict(pid=pid,ticks=ticks(pid),hz=os.sysconf('SC_CLK_TCK'),host_busy_ticks=sum(cpu[i] for i in [0,1,2,5,6]),host_softirq_ticks=cpu[6],worker_pids=workers,worker_ticks=sum(ticks(p) for p in workers),irq_pids=irq_pids,irq_ticks=sum(ticks(p) for p in irq_pids))))
"""
    return json.loads(ssh(host, "python3 -c " + shlex.quote(source)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, help="SSH destination for the running Linux client")
    parser.add_argument("--client-process", default="sgate-client", help="exact client process comm for isolated candidates")
    parser.add_argument("--client-irq-thread", action="append", default=[], help="exact kernel comm, e.g. irq/170-iwlwifi; repeat for multiple IRQ threads")
    parser.add_argument("--server", required=True, help="SSH destination for the downloader")
    parser.add_argument("--url", required=True, help="HTTP URL reachable through the VPN")
    parser.add_argument("--server-tun-device", default="sgate0", help="server TUN name for kernel-worker CPU accounting (up to 8 characters)")
    parser.add_argument("--measure-server", action="store_true", help="also sample sgate-server CPU ticks")
    parser.add_argument("--warmup-head", action="store_true", help="wait for VPN reconnection using HTTP HEAD before CPU sampling")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--label", default="vpn")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.runs < 1 or any(host.startswith("-") for host in (args.client, args.server)):
        parser.error("positive run count and valid SSH destinations required")
    if any(not re.fullmatch(r"[A-Za-z0-9_./:-]{1,15}", name) for name in args.client_irq_thread):
        parser.error("IRQ thread names must be exact kernel comm names (1..15 characters)")
    if args.measure_server and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,8}", args.server_tun_device):
        parser.error("TUN name must fit the kernel worker comm prefix: 1..8 characters")
    if args.warmup_head:
        ssh(args.server, "wget --no-proxy --quiet --spider --timeout=30 --tries=1 -- " + shlex.quote(args.url))
    results = []
    args.output.parent.mkdir(parents=True, exist_ok=True)
    for run in range(args.runs):
        before = snapshot(args.client, args.client_process, irq_threads=args.client_irq_thread)
        server_before = snapshot(args.server, "sgate-server", args.server_tun_device) if args.measure_server else None
        began = time.monotonic()
        # Keep output units out of parsing: the HTTP Content-Length supplies
        # bytes, and the clock covers the whole remote wget invocation.
        command = "LC_ALL=C wget --timeout=30 --tries=1 --progress=dot:giga -O /dev/null -- " + shlex.quote(args.url)
        transfer = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", args.server, command],
            text=True, capture_output=True, check=True,
        )
        elapsed = time.monotonic() - began
        after = snapshot(args.client, args.client_process, irq_threads=args.client_irq_thread)
        server_after = snapshot(args.server, "sgate-server", args.server_tun_device) if args.measure_server else None
        if before["pid"] != after["pid"]:
            raise RuntimeError("client restarted during measurement")
        match = re.search(r"Length: (\d+)", transfer.stderr)
        if match is None:
            raise RuntimeError("wget did not report a numeric Content-Length")
        size = int(match.group(1))
        if size == 0:
            raise RuntimeError("nonempty payload required")
        cpu = (after["ticks"] - before["ticks"]) / after["hz"]
        result = dict(
            label=args.label, run=run + 1, pid=after["pid"], bytes=size,
            elapsed_seconds=round(elapsed, 3), client_cpu_seconds=round(cpu, 3),
            client_cpu_percent=round(cpu / elapsed * 100, 2),
            MiB_per_second=round(size / elapsed / 2**20, 3),
            CPU_seconds_per_GiB=round(cpu / (size / 2**30), 3),
        )
        if args.client_irq_thread:
            if before["irq_pids"] != after["irq_pids"]:
                raise RuntimeError("client IRQ thread changed during measurement")
            irq_cpu = (after["irq_ticks"] - before["irq_ticks"]) / after["hz"]
            host_cpu = (after["host_busy_ticks"] - before["host_busy_ticks"]) / after["hz"]
            softirq_cpu = (after["host_softirq_ticks"] - before["host_softirq_ticks"]) / after["hz"]
            result.update(
                client_irq_pids=after["irq_pids"], client_irq_cpu_seconds=round(irq_cpu, 3),
                client_irq_cpu_percent=round(irq_cpu / elapsed * 100, 2),
                client_irq_CPU_seconds_per_GiB=round(irq_cpu / (size / 2**30), 3),
                client_plus_irq_cpu_percent=round((cpu + irq_cpu) / elapsed * 100, 2),
                client_plus_irq_CPU_seconds_per_GiB=round((cpu + irq_cpu) / (size / 2**30), 3),
                client_host_cpu_seconds=round(host_cpu, 3),
                client_host_cpu_percent=round(host_cpu / elapsed * 100, 2),
                client_host_softirq_seconds=round(softirq_cpu, 3),
            )
        if server_before is not None:
            if server_before["pid"] != server_after["pid"]:
                raise RuntimeError("server restarted during measurement")
            server_cpu = (server_after["ticks"] - server_before["ticks"]) / server_after["hz"]
            result.update(server_pid=server_after["pid"], server_cpu_seconds=round(server_cpu, 3),
                          server_cpu_percent=round(server_cpu / elapsed * 100, 2),
                          server_CPU_seconds_per_GiB=round(server_cpu / (size / 2**30), 3))
            if server_before["worker_pids"] != server_after["worker_pids"]:
                raise RuntimeError("TUN kernel worker restarted during measurement")
            worker_cpu = (server_after["worker_ticks"] - server_before["worker_ticks"]) / server_after["hz"]
            result.update(server_tun_worker_pids=server_after["worker_pids"],
                          server_tun_worker_cpu_seconds=round(worker_cpu, 3),
                          server_plus_tun_cpu_percent=round((server_cpu + worker_cpu) / elapsed * 100, 2),
                          server_plus_tun_CPU_seconds_per_GiB=round((server_cpu + worker_cpu) / (size / 2**30), 3))
            host_cpu = (server_after["host_busy_ticks"] - server_before["host_busy_ticks"]) / server_after["hz"]
            host_softirq = (server_after["host_softirq_ticks"] - server_before["host_softirq_ticks"]) / server_after["hz"]
            result.update(server_host_cpu_seconds=round(host_cpu, 3),
                          server_host_cpu_percent=round(host_cpu / elapsed * 100, 2),
                          server_host_CPU_seconds_per_GiB=round(host_cpu / (size / 2**30), 3),
                          server_host_softirq_seconds=round(host_softirq, 3))
        results.append(result)
        args.output.write_text(json.dumps(results, indent=2) + "\n")
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
