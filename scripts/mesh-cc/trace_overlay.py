"""Generate an isolated Go build overlay. Never linked into normal builds."""
import json
import sys
from pathlib import Path

dest = Path(sys.argv[1]).resolve()
dest.mkdir(parents=True, exist_ok=True)
root = Path(__file__).resolve().parents[2] / "third_party/quic-go"
files = {}

def instrument(name, hooks):
    src = root / name
    dst = dest / ("traced_" + src.name)
    input_file = Path(sys.argv[2]) if len(sys.argv)>2 and name=="receive_stream.go" else src
    code = input_file.read_text().replace('import (', 'import (\n "runtime/trace"', 1)
    if '"context"' not in code:
        code = code.replace('import (', 'import (\n "context"', 1)
    for needle, key, args in hooks:
        assert code.count(needle) == 1, needle
        guard = 'newFrame != nil && ' if key == 'repairpart' else ''
        code = code.replace(needle, 'if ' + guard + 'trace.IsEnabled() { trace.Logf(context.Background(), "' + key + '", "' +
                            ' '.join(['%d'] * (args.count(',')+2)) + '", time.Now().UnixNano(), ' + args + ') }; ' + needle)
    if name.endswith("sent_packet_handler.go"):
        code=code.replace('if trace.IsEnabled() { trace.Logf','if packetLost && isRegularPacket && encLevel == protocol.Encryption1RTT && trace.IsEnabled() { trace.Logf')
    if name == "packet_packer.go":
        code = code.replace('import (', 'import (\n "hash/crc32"', 1)
        needle = "if newPN := p.pnManager.PopPacketNumber(protocol.Encryption1RTT); newPN != pn {"
        assert code.count(needle)==1
        code = code.replace(needle, '''if trace.IsEnabled() && len(pl.streamFrames)>0 {
            stamp, tag := time.Now().UnixNano(), crc32.ChecksumIEEE(raw)
            for _,sf:=range pl.streamFrames {
                f:=sf.Frame
                trace.Logf(context.Background(),"wiretx","%d %d %d %d %d %d %d",stamp,pn,tag,len(raw),f.StreamID,f.Offset,f.DataLen())
            }
        }
        ''' + needle)
    if name == "connection.go":
        needle = "acked1RTTPacket, err := c.sentPacketHandler.ReceivedAck"
        code = code.replace(needle, '''if trace.IsEnabled() && encLevel==protocol.Encryption1RTT {
            stamp:=time.Now().UnixNano()
            for _,r:=range frame.AckRanges { trace.Logf(context.Background(),"ackspan","%d %d %d",stamp,r.Smallest,r.Largest) }
        }
        ''' + needle)
    dst.write_text(code)
    files[str(src)] = str(dst)

instrument("connection.go", [
    ('if c.receivedPacketHandler.IsPotentiallyDuplicate(pn, protocol.Encryption1RTT)', 'wirerx', 'p.rcvTime.UnixNano(), pn'),
    ("acked1RTTPacket, err := c.sentPacketHandler.ReceivedAck", "ackin", "rcvTime.UnixNano(), frame.LargestAcked()"),
])
instrument("packet_packer.go", [])
instrument("internal/ackhandler/sent_packet_handler.go", [
    ("if packetLost {\n\t\t\tpnSpace.history.DeclareLost", "losscheck", "p.PacketNumber, p.SendTime.UnixNano(), lostSendTime.UnixNano(), pnSpace.largestAcked"),
])
instrument("receive_stream.go", [
    ("s.readWaiting = true", "waitread", "s.streamID, s.frameQueue.readPos, len(s.frameQueue.queue)"),
    ("s.mutex.Lock()\n\t\t\ts.readWaiting = false", "wakeread", "s.streamID"),
    ("if err := s.frameQueue.Push(", "arrive", "s.streamID, frame.Offset, frame.DataLen(), s.frameQueue.readPos"),
])
instrument("send_stream.go", [
    ("n := len(s.retransmissionQueue)", "loststream", "s.streamID, f.Offset, f.DataLen()"),
    ("return newFrame, true\n\t}\n\ts.retransmissionQueue[0]", "repairpart", "s.streamID, newFrame.Offset, newFrame.DataLen()"),
    ("s.retransmissionQueue[0] = nil", "repair", "s.streamID, f.Offset, f.DataLen()"),
])
(dest / "overlay.json").write_text(json.dumps({"Replace": files}))
