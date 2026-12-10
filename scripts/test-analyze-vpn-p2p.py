#!/usr/bin/env python3
"""Acceptance must distinguish fast traffic from verified, stable P2P."""
import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('p2p_analyzer', Path(__file__).with_name('analyze-vpn-p2p.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def samples(rounds=5):
    rows = []
    for number in range(1, rounds + 1):
        for mode in ('bare', 'vpn'):
            stats = dict(connections_total=1, tx_ip_bytes=0, rx_ip_bytes=0,
                         direct_tx_ip_bytes=number * 1000, direct_rx_ip_bytes=number * 1000,
                         direct_send_queue_drops=0, network_changes=0)
            snapshot = dict(generation='session-1', stats=stats, peer_paths=[dict(
                ip='10.77.1.2', state='direct', tcp_state='direct', endpoint='192.0.2.5:1234',
                data_endpoint='192.0.2.5:1234', data_local_endpoint='192.0.2.136:4321')])
            rows.append(dict(mode=mode, round=number, verified_both_directions=True,
                             target=('192.0.2.5:29101' if mode == 'bare' else '10.77.1.2:29101'),
                             local_endpoint=('192.0.2.136:4000' if mode == 'bare' else '10.77.2.2:4000'),
                             remote_endpoint=('192.0.2.5:29101' if mode == 'bare' else '10.77.1.2:29101'),
                             bytes_each_direction=8388608, upload_mbps=100 if mode == 'bare' else 95,
                             download_mbps=100 if mode == 'bare' else 95, upload_seconds=1,
                             download_seconds=1, sha256='test', finished_utc='2026-12-10T00:00:00Z',
                             before=copy.deepcopy(snapshot), after=copy.deepcopy(snapshot)))
    for row in rows:
        if row['mode'] == 'vpn':
            row['after']['stats']['direct_tx_ip_bytes'] += 1000
            row['after']['stats']['direct_rx_ip_bytes'] += 1000
    return rows


class Acceptance(unittest.TestCase):
    def test_verified_five_rounds_pass(self):
        self.assertTrue(module.analyze(samples())['all_pairs_p2p_acceptance_passed'])

    def test_fast_incomplete_or_mixed_path_fails(self):
        mutations = [lambda s: s.pop('peer_paths'),
                     lambda s: s['peer_paths'][0].update(tcp_state='relay'),
                     lambda s: s['peer_paths'][0].update(data_endpoint='192.0.2.6:1234'),
                     lambda s: s['peer_paths'][0].update(data_local_endpoint='192.0.2.137:4321'),
                     lambda s: s['stats'].update(tx_ip_bytes=100),
                     lambda s: s['stats'].update(direct_send_queue_drops=1),
                     lambda s: s.update(generation='new-session'),
                     lambda s: s.pop('generation'),
                     lambda s: s['stats'].update(direct_rx_ip_bytes=5000)]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                rows = samples()
                mutate(rows[-1]['after'])
                result = module.analyze(rows)
                self.assertTrue(result['median_throughput_threshold_met'])
                self.assertFalse(result['median_p2p_acceptance_passed'])

    def test_unavailable_snapshot_fails_without_crashing(self):
        rows = samples()
        rows[-1]['before'] = None
        self.assertFalse(module.analyze(rows)['median_p2p_acceptance_passed'])

    def test_three_rounds_are_diagnostic_only(self):
        self.assertFalse(module.analyze(samples(3))['median_p2p_acceptance_passed'])

    def test_median_success_does_not_hide_slow_pair(self):
        rows = samples()
        rows[-1]['download_mbps'] = 80
        result = module.analyze(rows)
        self.assertTrue(result['median_p2p_acceptance_passed'])
        self.assertFalse(result['all_pairs_p2p_acceptance_passed'])


if __name__ == '__main__':
    unittest.main()
