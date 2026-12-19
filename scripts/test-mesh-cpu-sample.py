import runpy
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sample = runpy.run_path(str(Path(__file__).with_name('mesh-cpu-sample.py')))


class TestSampler(unittest.TestCase):
    def test_host(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            self.assertEqual(sample['host_counters'](p), {})
            (p / 'net').mkdir()
            (p / 'net/softnet_stat').write_text('a 2 3 0\n10 1 0 0\n')
            (p / 'stat').write_text('cpu 1 2 3 4 5 6 7 8 9 10\n')
            counters = sample['host_counters'](p)
            self.assertEqual(counters, dict(processed=26, dropped=3, time_squeeze=3,
                                            softirq_ticks=7, steal_ticks=8))
            a = (0, 7, 0, 0, {}, {}, dict(dropped=5, processed=10))
            b = (1000000000, 7, 0, 0, {}, {}, counters)
            self.assertEqual(sample['interval'](a, b, 100)['host'], dict(hz=100, processed=16))

    def test_counters(self):
        a = (0, 7, 30, 40, {(8, 2): (1000, 2000, 4)}, {'syscr': 10})
        b = (2000000000, 7, 40, 43, {(8, 2): (201000, 32000, 6)}, {'syscr': 12})
        result = sample['interval'](a, b, 100)
        self.assertEqual(result['user_pct'], 5)
        self.assertEqual(result['kernel_pct'], 1.5)
        self.assertEqual(result['slices_s'], 1)
        self.assertEqual(result['run_us_per_slice'], 100)
        self.assertEqual(result['wait_us_per_slice'], 15)
        self.assertEqual(result['syscr'], 2)

    def test_replacement(self):
        a = (0, 7, 30, 40, {(8, 2): (1000, 2000, 4)}, {})
        b = (2000000000, 7, 40, 43, {(8, 3): (201000, 32000, 6)}, {})
        result = sample['interval'](a, b, 100)
        self.assertTrue(result['threads_changed'])
        self.assertNotIn('slices_s', result)
        with self.assertRaises(RuntimeError):
            sample['interval'](a, (b[0], 9, *b[2:]), 100)

    def test_comm_with_parentheses(self):
        with TemporaryDirectory() as d:
            p = Path(d)
            (p / 'stat').write_text('100 (service ) name) S ' + ' '.join(map(str, range(4, 23))))
            self.assertEqual(sample['stat'](p), (22, 14, 15))


if __name__ == '__main__':
    unittest.main()
