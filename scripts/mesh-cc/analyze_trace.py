"""Parse paired go tool trace -d=parsed dumps. Times in nanoseconds unless noted."""
import csv
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

source, mode = Path(sys.argv[1]), sys.argv[2]
start = int(re.search(r'^START (\d+)', Path(mode+'.log').read_text(), re.M)[1])*10**6
end = start + int(sys.argv[3])*10**9
event = re.compile(r'G=(\d+) Log Time=(\d+) .*Category="(\w+)" Message="([0-9 ]+)"')
state = re.compile(r'Time=(\d+) Resource=Goroutine\((\d+)\).* (Waiting->Runnable|Runnable->Running)$')


def stats(label, samples):
    v = sorted(samples)
    if not v:
        print(label, 0)
        return
    print(label, len(v), *(round(x/1e6, 4) for x in
          (v[(len(v)-1)//2],v[math.ceil(len(v)*.99)-1],v[-1],sum(v))))


def parse(side):
    ready, events, wakes = {}, [], []
    blocked, origins = {}, {}
    waiting = None
    sleep = re.compile(r'Resource=Goroutine\((\d+)\).* Running->Waiting$')
    with (source / f'{mode}-{side}.dump').open() as f:
        for line in f:
            if line.startswith('M='):
                waiting = None
            if waiting is not None and line.startswith('\t') and ' @ ' in line:
                fn = line.split()[0]
                if fn.startswith(('github.com/quic-go/', 'sgate/', 'runtime.trace', 'runtime/trace')):
                    blocked[waiting] = fn
                    waiting = None
            if ' Log Time=' in line:
                m = event.search(line)
                if m:
                    g,t,key,msg = m.groups()
                    wall,*fields = map(int,msg.split())
                    events.append((wall,key,int(g),fields,int(t)))
            elif 'StateTransition' in line:
                if 'Running->Waiting' in line:
                    match = sleep.search(line)
                    if match:
                        waiting = int(match[1])
                        blocked[waiting] = 'other'
                    continue
                m = state.search(line)
                if not m:
                    continue
                t,g,what=m.groups()
                if what.startswith('Waiting'):
                    ready[int(g)]=int(t)
                    origins[int(g),int(t)] = blocked.pop(int(g), 'other')
                elif int(g) in ready:
                    wakes.append((int(g),ready.pop(int(g)),int(t)))
    # Match Go monotonic event timestamps to wall time, using the least
    # observed Logf overhead. Both processes use the same Linux host clock.
    delta=max(w-t for w,_,_,_,t in events)
    counts = Counter(origins[g,a] for g,a,_ in wakes if start <= a+delta < end)
    with open(f'{mode}-{side}-wakes.csv','w',newline='') as output:
        writer = csv.writer(output)
        writer.writerow(['wait_site','wakes'])
        writer.writerows(counts.most_common())
    wakes=[(g,a+delta,b+delta) for g,a,b in wakes if start<=a+delta<end]
    tail=[e for e in events if e[0]>=end and e[1]=='arrive']
    events=sorted(e for e in events if start<=e[0]<end)
    stats(('RX','TX')[side]+' wake_to_run',[b-a for g,a,b in wakes])
    return events,wakes,tail


print("metric count median_ms p99_ms max_ms total_ms")
rx,rw,tail=parse(0)
tx,tw,_=parse(1)
acks=sorted({v[0] for _,k,_,v,_ in tx if k=='ackin'})
stats('ack_interarrival',[b-a for a,b in zip(acks,acks[1:])])
stats('ack_processing',[w-v[0] for w,k,_,v,_ in tx if k=='ackin' and w>=v[0]])
loss,repairs={},defaultdict(list)
queue=[]
for w,k,g,v,_ in tx:
    if k=='ackin' or v[0]!=0:
        continue
    if k=='loststream':
        loss[v[1]]=w
    if k in ('repair','repairpart'):
        repairs[v[1]].append(w)
        if v[1] in loss:
            queue.append(w-loss.pop(v[1]))
stats('loss_to_repack',queue)
reader={g for _,k,g,v,_ in rx if k=='waitread' and v[0]==0}
stats('reader_wake_to_run',[b-a for g,a,b in rw if g in reader])
wait=None
gaps=[]
wake_count=empty=0
awake=False
for w,k,g,v,_ in rx:
    if k=='ackin' or v[0]!=0:
        continue
    if k=='wakeread':
        wake_count+=1
        awake=True
    if k=='waitread':
        if awake and wait and wait[0]==v[1]:
            empty+=1
        awake=False
        if not wait or wait[0]!=v[1]:
            wait=[v[1],w,w if v[2] else None]
    if k=='arrive' and wait:
        pos,begin,gap=wait
        if v[1]>pos and gap is None:
            wait[2]=w
        if v[1]<=pos<v[1]+v[2]:
            if gap is not None:
                attempts=[t for t in repairs[pos] if t<w]
                gaps.append((pos,begin,gap,w,len(attempts)))
            wait=None
print('bulk_read_notifications',wake_count,'empty',empty)
stats('gap_wait',[w-gap for _,_,gap,w,_ in gaps])
stats('gap_with_repack',[w-gap for _,_,gap,w,n in gaps if n])
# A final gap is right-censored. Include its observed portion in the
# timeline but never use it as a completed repair in the percentiles.
observed=list(gaps)
if wait and wait[2] is not None:
    pos,begin,gap=wait
    print('unfinished_gap_ms',round((end-gap)/1e6,3),'offset',pos)
    observed.append((pos,begin,gap,end,len(repairs[pos])))
    for w,_,_,v,_ in tail:
        if v[0]==0 and v[1]<=pos<v[1]+v[2]:
            print('late_fill_ms_after_end',round((w-end)/1e6,3),'gap_ms',round((w-gap)/1e6,3))
            break
with open(mode+'-gaps.csv','w') as f:
    out=csv.writer(f)
    out.writerow(['offset','wait_start_ms','gap_start_ms','filled_ms','gap_ms','repack_count','max_wake_delay_ms','max_ack_interval_ms'])
    for pos,begin,gap,w,n in gaps:
        delay=max([b-a for _,a,b in rw+tw if gap<=a<w] or [0])
        interval=max([b-a for a,b in zip(acks,acks[1:]) if a<w and b>gap] or [0])
        out.writerow([pos]+[round(x/1e6,3) for x in (begin-start,gap-start,w-start,w-gap)]+[n,delay/1e6,interval/1e6])

# Same 500 ms grid as the lab's application-level byte counter.
reads = [0] + [int(n) for n in re.findall(r'^READ \d+ (\d+)',Path(mode+'.log').read_text(), re.M)]
reads.append(int(re.search(r'bytes=(\d+)',Path(mode+'.log').read_text())[1]))
assert len(reads)==2*int(sys.argv[3])+1
with open(mode+'-timeline.csv','w') as f:
    out=csv.writer(f)
    out.writerow(['end_ms','delivered_bytes','rx_wakes','tx_wakes','reader_wakes',
                  'rx_max_sched_ms','tx_max_sched_ms','ack_batches','max_ack_interval_ms',
                  'gap_blocked_ms','loss_events','repack_events'])
    for i in range(len(reads)-1):
        lo=start+i*500000000
        hi=lo+500000000
        rxw=[(g,b-a) for g,a,b in rw if lo<=a<hi]
        txw=[b-a for _,a,b in tw if lo<=a<hi]
        ack=[b-a for a,b in zip(acks,acks[1:]) if lo<=b<hi]
        gaps_ns=sum(max(0,min(hi,w)-max(lo,gap)) for _,_,gap,w,_ in observed)
        kinds=[k for w,k,g,v,_ in tx if lo<=w<hi and k!='ackin' and v[0]==0]
        out.writerow([(i+1)*500,reads[i+1]-reads[i],len(rxw),len(txw),sum(g in reader for g,_ in rxw),
                      max((d for _,d in rxw),default=0)/1e6,max(txw,default=0)/1e6,
                      sum(lo<=a<hi for a in acks),max(ack,default=0)/1e6,gaps_ns/1e6,
                      kinds.count('loststream'),kinds.count('repair')+kinds.count('repairpart')])
