"""Join private TUN decisions to QUIC stream intervals. No payload retained."""
import bisect
import collections
import csv
import re
import sys
from pathlib import Path

source, mode = Path(sys.argv[1]), sys.argv[2]
log=(source/f'trace-{mode}.log').read_text()
start=int(re.search(r'^START (\d+)',log,re.M)[1])*10**6
duration=int(sys.argv[3])
end=start+duration*10**9
bridge = collections.defaultdict(dict)
for line in log.splitlines():
    if line.startswith("WIRE "):
        _,ts,event,crc,size=line.split()
        rec=bridge[int(crc),int(size)]
        if event in rec: rec["ambiguous"]=True
        rec[event]=int(ts)


def events(side):
    with (source/f'{mode}-{side}.dump').open() as f:
        for line in f:
            if ' Log Time=' in line:
                m=re.search(r'Category="(wiretx|wirerx|losscheck|ackspan|repairpart|repair)" Message="([0-9 ]+)"',line)
                if m:
                    yield m[1],list(map(int,m[2].split()))


received={v[2]:v[1] for k,v in events(0) if k=='wirerx'}
reordered=set()
highest=-1
for pn in sorted(received,key=received.get):
    if pn<highest:
        reordered.add(pn)
    highest=max(highest,pn)
repairs=collections.defaultdict(collections.deque)
packets={}
loss={}
acks={}
for k,v in events(1):
    t,pn,*args=v
    if k=='wiretx':
        tag,size,sid,pos,n=args
        if n:
            packets.setdefault(pn,(t,(tag,size),[]))[2].append((sid,pos,n))
    elif k in ('repair','repairpart'):
        repairs[(pn,*args)].append(t)
    elif k=='losscheck':
        loss[pn]=(t,"time" if args[0]<=args[1] else "number")
    elif k=='ackspan':
        for i in range(pn,args[0]+1):
            acks.setdefault(i,t)

seen={}
ends=collections.defaultdict(list)
original=collections.defaultdict(list)
rows=[]
stats=collections.Counter()
for pn,(t,tag,frames) in sorted(packets.items()):
    assert tag not in seen, "duplicate datagram tag"
    seen[tag]=pn
    b=bridge.get(tag,{})
    assert "ambiguous" not in b, "ambiguous datagram"
    rx=received.get(pn)
    lt,cause=loss.get(pn,(None,None))
    status=next((k for k in ('queue_drop','trace_drop','delivered') if k in b),'unknown')
    if status.endswith('_drop'):
        assert rx is None and pn not in acks, 'drop contradicted by receiver or ACK'
    if lt:
        if rx and status=='delivered':
            status='late' if rx>lt else 'received_before_loss'
        elif status=='delivered':
            status='unconfirmed'
    if status=='delivered' and not rx:
        status='unconfirmed'
    if start<=t<end:
        stats[status,bool(lt)]+=1
    for stream,pos,n in frames:
        bounds=ends[stream]
        if not bounds or pos>=bounds[-1]:
            assert pos==(bounds[-1] if bounds else 0)
            original[stream].append(pn)
            bounds.append(pos+n)
        i=bisect.bisect_right(bounds,pos)
        assert pos+n<=bounds[i], "unexpected merged retransmission"
        orig=original[stream][i]
        role='original'
        if orig!=pn:
            key=(stream,pos,n)
            role='repair' if repairs[key] and repairs[key][0]<=t else 'spare'
            if role=='repair':
                repairs[key].popleft()
        if not start<=t<end:
            continue
        rows.append([stream,pos,n,orig,pn,t,b.get('enter'),int('delay' in b),b.get('trace_drop') or b.get('queue_drop') or b.get('delivered'),rx,lt,cause,acks.get(pn),status,int(pn in reordered),role])
with open(mode+'-wire.csv','w') as f:
    writer=csv.writer(f)
    writer.writerow('stream offset length original_pn pn packed_ns bridge_ns delayed decision_ns received_ns lost_ns reason ack_ns outcome reordered role'.split())
    writer.writerows(rows)
print('packets',sum(stats.values()),'frames',len(rows),'statuses',stats)
for sid in (0,4):
    data=[r for r in rows if r[0]==sid]
    origin=collections.defaultdict(list)
    for r in data:
        origin[r[3]].append(r)
    print('stream',sid,'first',len(origin),'retry fragments',sum(r[3]!=r[4] for r in data))
    repeats=[a for a in origin.values() if len({r[4] for r in a if r[13].endswith('_drop') and r[1]==a[0][1]})>=2]
    print('same prefix dropped twice',len(repeats),'delayed and falsely lost',sum(r[7] and r[10] is not None and r[9] is not None for r in data))
    if repeats:
        print('example',[(r[1],r[4],r[13]) for r in max(repeats,key=len)][:10])
print('out of order falsely lost',len({r[4] for r in rows if r[14] and r[10]}))

print('roles',collections.Counter(r[-1] for r in rows))
print('declared loss',collections.Counter((r[11],r[13]) for r in rows if r[10]))
print('false loss later acknowledged',sum(bool(r[10] and r[9] and r[12] and r[12]>r[10]) for r in rows))
assert packets and stats, 'no matching STREAM packets'
for r in rows:
    if r[-1]=='spare':
        main=next((a for a in reversed(rows) if a[:3]==r[:3] and a[4]<r[4]),None)
        if main and main[13].endswith('_drop') and r[9]:
            later=[a for a in rows if a[0:2]==r[0:2] and a[4]>r[4]]
            print('spare delivered after main drop', r[1], main[4], r[4],
                  'ack_before_main_loss', bool(r[12] and main[10] and r[12]<main[10]),
                  'subsequent_repair', [a[4] for a in later])
