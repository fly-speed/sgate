#!/usr/bin/env python3
"""Summarize alternating Windows TCP/SHA-256 benchmark JSON without cherry-picking."""
import argparse
import ipaddress
import json
from pathlib import Path
import statistics


def host(target):
    return target.rsplit(':', 1)[0].strip('[]')


def analyze(rows):
    pairs = {}
    samples = []
    for row in rows:
        if row['verified_both_directions'] is not True:
            raise ValueError('integrity check failed')
        mode, number = row['mode'], row['round']
        if mode not in ('bare', 'vpn') or mode in pairs.setdefault(number, {}):
            raise ValueError('invalid or duplicate round/mode')
        if any(row[k] <= 0 for k in ('upload_mbps', 'download_mbps', 'bytes_each_direction')):
            raise ValueError('nonpositive measurement')
        pairs[number][mode] = row
        summary = {k: row[k] for k in ('round', 'mode', 'target', 'bytes_each_direction',
                                      'upload_mbps', 'download_mbps', 'upload_seconds',
                                      'download_seconds', 'sha256', 'finished_utc')}
        summary['vpn_cpu_seconds'] = row.get('vpn_cpu_seconds')
        for key in ('local_endpoint', 'remote_endpoint'):
            if key in row:
                summary[key] = row[key]
        before, after = row.get('before') or {}, row.get('after') or {}
        a, b = before.get('stats', before), after.get('stats', after)
        keys = ('direct_tx_ip_bytes', 'direct_rx_ip_bytes', 'tx_ip_bytes', 'rx_ip_bytes',
                'dropped_packets', 'connections_total', 'direct_send_queue_drops',
                'network_changes')
        summary['counter_deltas'] = {k: b[k] - a[k] for k in keys if k in a and k in b}
        summary['direct_queue_peak_packets'] = b.get('direct_send_queue_peak_packets')
        summary['direct_max_write_wait_ms'] = b.get('direct_stream_max_write_wait_ms')
        summary['paths_before'] = before.get('peer_paths')
        summary['paths_after'] = after.get('peer_paths')
        device_before, device_after = before.get('device_stats') or {}, after.get('device_stats') or {}
        summary['device_write_deltas'] = {
            k: device_after[k] - device_before[k]
            for k in ('write_batches', 'write_packets') if k in device_before and k in device_after}
        summary['device_max_write_batch'] = device_after.get('max_write_batch')
        samples.append(summary)
    if len(pairs) < 3 or any(set(p) != {'bare', 'vpn'} for p in pairs.values()):
        raise ValueError('at least three complete paired rounds required')
    family_matches, endpoint_matches, source_matches = [], [], []
    for pair in pairs.values():
        if pair['bare']['bytes_each_direction'] != pair['vpn']['bytes_each_direction']:
            raise ValueError('paired payload sizes differ')
        physical = host(pair['bare'].get('remote_endpoint') or pair['bare']['target'])
        source = host(pair['bare']['local_endpoint']) if pair['bare'].get('local_endpoint') else None
        version = ipaddress.ip_address(physical).version
        for boundary in ('before', 'after'):
            snapshot = pair['vpn'].get(boundary) or {}
            for path in snapshot.get('peer_paths') or []:
                if path.get('ip') == host(pair['vpn']['target']) and path.get('endpoint'):
                    endpoint = host(path.get('data_endpoint') or path['endpoint'])
                    family_matches.append(ipaddress.ip_address(endpoint).version == version)
                    endpoint_matches.append(endpoint == physical)
                    if source and path.get('data_local_endpoint'):
                        source_matches.append(source == host(path['data_local_endpoint']))
    directions = {}
    for key in ('upload_mbps', 'download_mbps'):
        bare = [pair['bare'][key] for pair in pairs.values()]
        vpn = [pair['vpn'][key] for pair in pairs.values()]
        ratios = [pair['vpn'][key] / pair['bare'][key] for pair in pairs.values()]
        directions[key] = dict(bare_median=statistics.median(bare), vpn_median=statistics.median(vpn),
                               bare_min=min(bare), bare_max=max(bare), vpn_min=min(vpn), vpn_max=max(vpn),
                               ratio_of_medians=statistics.median(vpn)/statistics.median(bare),
                               paired_ratios=ratios, median_paired_ratio=statistics.median(ratios))
    tcp_paths = [path for sample in samples if sample['mode'] == 'vpn'
                 for boundary in ('paths_before', 'paths_after')
                 for path in sample.get(boundary) or []
                 if path.get('ip') == host(sample['target'])]
    connections = []
    cumulative = []
    for row in rows:
        for boundary in ('before', 'after'):
            snapshot = row.get(boundary) or {}
            stats = snapshot.get('stats', snapshot)
            if 'connections_total' in stats:
                connections.append(stats['connections_total'])
            cumulative.append(stats)
    counter_keys = ('direct_tx_ip_bytes', 'direct_rx_ip_bytes', 'tx_ip_bytes', 'rx_ip_bytes',
                    'connections_total', 'direct_send_queue_drops', 'network_changes')
    monotonic = all(b[k] >= a[k] for a, b in zip(cumulative, cumulative[1:])
                    for k in counter_keys if k in a and k in b)
    queue_drops = [s['direct_send_queue_drops'] for s in cumulative
                   if 'direct_send_queue_drops' in s]
    relay_quiet = all(all(k in s for s in cumulative) and
                      len({s[k] for s in cumulative}) == 1
                      for k in ('tx_ip_bytes', 'rx_ip_bytes'))
    result = dict(rounds=len(pairs), integrity='PASS', directions=directions, samples=samples,
                complete_vpn_path_observations=len(tcp_paths) == 2 * len(pairs),
                observed_primary_connections_stable=bool(connections) and len(set(connections)) == 1,
                observed_cumulative_counters_monotonic=monotonic,
                observed_direct_queue_no_overflow=bool(queue_drops) and max(queue_drops) == min(queue_drops),
                observed_primary_relay_quiet=relay_quiet,
                observed_tcp_data_lanes=sorted({path.get('tcp_data_lanes', 0) for path in tcp_paths}),
                observed_striped_tcp_available=bool(tcp_paths) and all(
                    path.get('tcp_data_lanes', 0) >= 2 for path in tcp_paths),
                observed_address_families_match=bool(family_matches) and all(family_matches),
                observed_physical_destinations_match=bool(endpoint_matches) and all(endpoint_matches),
                observed_physical_sources_match=len(source_matches) == 2 * len(pairs) and all(source_matches),
                observed_tcp_paths_direct=bool(tcp_paths) and all(
                    path.get('tcp_state', path.get('state')) == 'direct' for path in tcp_paths),
                observed_native_udp_available=bool(tcp_paths) and all(
                    path.get('udp_data_endpoint') for path in tcp_paths),
                median_throughput_threshold_met=all(x['ratio_of_medians'] >= .90 for x in directions.values()),
                median_paired_throughput_threshold_met=all(
                    x['median_paired_ratio'] >= .90 for x in directions.values()),
                all_paired_samples_above_threshold=all(
                    min(x['paired_ratios']) >= .90 for x in directions.values()),
                limitations=['Counter boundaries follow the log sampling interval and are approximate.',
                             'Mixed direct/relay traffic measures routing policy, not a pure P2P path.',
                             'Short Wi-Fi measurements cannot guarantee throughput on other LANs.'])

    vpn_samples = [sample for sample in samples if sample['mode'] == 'vpn']
    result['observed_direct_business_bytes_both_directions'] = bool(vpn_samples) and all(
        sample['counter_deltas'].get('direct_tx_ip_bytes', 0) > 0 and
        sample['counter_deltas'].get('direct_rx_ip_bytes', 0) > 0 for sample in vpn_samples)
    generations = [(row.get(boundary) or {}).get('generation')
                   for row in rows if row['mode'] == 'vpn'
                   for boundary in ('before', 'after')]
    result['observed_session_generations_stable'] = bool(generations) and all(generations) and len(set(generations)) == 1
    # Throughput alone is insufficient: a fast relay or an incomplete snapshot
    # must never count as verified P2P acceptance. Keep individual diagnostics.
    required = ('complete_vpn_path_observations', 'observed_primary_connections_stable',
                'observed_session_generations_stable', 'observed_direct_business_bytes_both_directions',
                'observed_cumulative_counters_monotonic',
                'observed_direct_queue_no_overflow', 'observed_primary_relay_quiet',
                'observed_address_families_match', 'observed_physical_destinations_match',
                'observed_physical_sources_match', 'observed_tcp_paths_direct',
                'median_throughput_threshold_met', 'median_paired_throughput_threshold_met')
    failed = [key for key in required if not result[key]]
    if len(pairs) < 5:
        failed.append('at_least_five_paired_rounds')
    result['p2p_acceptance_failed_checks'] = failed
    result['median_p2p_acceptance_passed'] = not failed
    result['all_pairs_p2p_acceptance_passed'] = not failed and result['all_paired_samples_above_threshold']
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = analyze(json.loads(args.input.read_text(encoding='utf-8-sig')))
    rendered = json.dumps(result, indent=2) + '\n'
    if args.output:
        args.output.write_text(rendered)
    else:
        print(rendered, end='')


if __name__ == '__main__':
    main()
