import hashlib
import importlib.util
from pathlib import Path
import socket
import struct
import unittest

spec = importlib.util.spec_from_file_location('mesh_udp_diagnose', Path(__file__).with_name('mesh-udp-diagnose.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def frame(src='10.1.0.1', dst='1.2.3.4', sport=1000, dport=8447, payload=b'ciphertext-not-for-logging', vlan=False, ihl=20, frag=0):
    udp = struct.pack('!HHHH', sport, dport, len(payload) + 8, 0) + payload
    ip = bytearray(ihl)
    ip[0] = 0x40 | (ihl // 4)
    ip[2:4] = struct.pack('!H', ihl + len(udp))
    ip[6:8] = struct.pack('!H', frag)
    ip[9] = 17
    ip[12:16] = socket.inet_aton(src)
    ip[16:20] = socket.inet_aton(dst)
    eth = bytes(12) + (b'\x81\x00\x00\x01\x08\x00' if vlan else b'\x08\x00')
    return eth + ip + udp


def bounds():
    return [{'type': 'ready', 'timestamp_ns': 0}, {'type': 'finish', 'timestamp_ns': 100_000_000_000,
            'fatal': False, 'kernel_drops': 0, 'returncode': 0}]


def packet(at=50, h='abc', src='10.0.0.1', dst='2.2.2.2'):
    return {'type': 'udp', 'timestamp_ns': at * 1_000_000_000, 'sha256': h,
            'src': src, 'dst': dst}


class DiagnosticTests(unittest.TestCase):
    nodes = {'A': {'public_ip': '1.1.1.1'}, 'B': {'public_ip': '2.2.2.2'}}

    def compare(self, a, b):
        return m.correlate(self.nodes, {'A': a, 'B': b}, [('A', 'B')])[0]

    def test_pcap_fragmented_reads_and_timestamp(self):
        data = frame()
        pcap = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        pcap += struct.pack('<IIII', 123, 456, len(data), len(data)) + data
        reader, rows = m.PcapStream(), []
        for byte in pcap:
            rows.extend(reader.feed(bytes([byte])))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], 123_000_456_000)
        result = m.decode_packet(rows[0][1], rows[0][2])
        self.assertEqual(result['sha256'], hashlib.sha256(b'ciphertext-not-for-logging').hexdigest())
        self.assertNotIn('ciphertext-not-for-logging', str(result))

    def test_nat_does_not_change_digest(self):
        a, b = frame(), frame(src='9.8.7.6', dst='10.0.0.2', sport=5000)
        self.assertEqual(m.decode_packet(a, len(a))['sha256'], m.decode_packet(b, len(b))['sha256'])

    def test_vlan_and_ip_options(self):
        a, b = frame(), frame(vlan=True, ihl=24)
        self.assertEqual(m.decode_packet(a, len(a))['sha256'], m.decode_packet(b, len(b))['sha256'])

    def test_fragment_and_offload_are_not_network_loss_evidence(self):
        a = frame(frag=0x2000)
        self.assertEqual(m.decode_packet(a, len(a))['type'], 'fragmented_outer')
        a = bytearray(frame())
        a[16:18] = struct.pack('!H', 6000)
        self.assertEqual(m.decode_packet(a, len(a))['type'], 'offload_or_truncated')
        a = frame()
        self.assertEqual(m.decode_packet(a, len(a) + 10)['type'], 'offload_or_truncated')

    def test_missing_with_zero_received_is_not_silently_skipped(self):
        result = self.compare(bounds() + [packet()], bounds())
        self.assertEqual(result['verdict'], 'missing_between_host_capture_points')
        self.assertEqual(len(result['missing']), 1)

    def test_received_after_nat_matches(self):
        result = self.compare(bounds() + [packet()], bounds() + [packet(src='1.1.1.1', dst='10.0.0.2')])
        self.assertEqual(result['verdict'], 'no_network_loss_observed')
        self.assertEqual(result['matched'], 1)

    def test_duplicate_payloads_use_counts(self):
        result = self.compare(bounds() + [packet(), packet(51)], bounds() + [packet(src='1.1.1.1')])
        self.assertEqual(result['matched'], 1)
        self.assertEqual(len(result['missing']), 1)

    def test_collector_loss_invalidates_verdict(self):
        b = bounds()
        b[-1]['kernel_drops'] = 1
        self.assertEqual(self.compare(bounds() + [packet()], b)['verdict'], 'incomplete_capture')
        self.assertEqual(self.compare(bounds() + [packet()], bounds()[:-1])['verdict'], 'incomplete_capture')
        self.assertEqual(self.compare(bounds() + [packet()], bounds() + [{'type': 'fragmented_outer'}])['verdict'], 'incomplete_capture')

    def test_guard_excludes_start_and_end(self):
        result = self.compare(bounds() + [packet(1), packet(99)], bounds())
        self.assertEqual(result['verdict'], 'insufficient_traffic')
        self.assertEqual(result['missing'], [])


if __name__ == '__main__':
    unittest.main()
