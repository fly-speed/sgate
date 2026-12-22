import os
import tempfile
import unittest
from unittest.mock import patch
import datetime as dt
from pathlib import Path
os.environ.setdefault('STATE_DIRECTORY','.')
import check as c


class TestChecks(unittest.TestCase):
    @patch('check.time.sleep')
    @patch('check.search',return_value=[])
    def test_no_hits_restarts_and_next_day(self,query,sleep):
        with tempfile.TemporaryDirectory() as d, patch.object(c,'STATE',Path(d)), patch.dict(
                os.environ,CREDENTIALS_DIRECTORY=d):
            (Path(d)/'baidu-free.key').write_text('mock')
            day = dt.datetime(2026,12,22)
            info = c.baidu(day)
            self.assertEqual(info['attempts'],c.URLS)
            self.assertEqual(info['matches'],[])
            self.assertEqual(c.baidu(day),info)
            self.assertEqual(query.call_count,6)
            c.baidu(day+dt.timedelta(days=1))
            self.assertEqual(query.call_count,12)

    def test_completion(self):
        r = dict(google=dict(path=c.MAP,lastDownloaded='2026-12-22T07:10:00Z',
                             isPending=False,errors='0',type='sitemap'),
                 public={p:200 for p in c.PATHS+['/sitemap.xml','/robots.txt']},
                 baidu_search=dict(status='checked',matches=c.URLS[:]))
        self.assertTrue(c.finished(r))
        for changes in [dict(isPending=True),dict(errors='1'),dict(lastDownloaded=None)]:
            self.assertFalse(c.finished(dict(r,google=dict(r['google'],**changes))))
        r['baidu_search']['matches'].pop()
        self.assertFalse(c.finished(r))

    def test_search(self):
        with tempfile.TemporaryDirectory() as d, patch.object(c,'STATE',Path(d)), patch.dict(
                os.environ,CREDENTIALS_DIRECTORY=d), patch.object(c,'search') as query:
            day = dt.datetime(2026,12,22)
            self.assertEqual(c.baidu(day)['matches'],[])
            (Path(d)/'baidu-free.key').write_text('mock')
            query.return_value = [c.SITE+'?q=1','https://www.sgate.cc/',c.URLS[1]]
            self.assertEqual(c.baidu(day)['matches'],[c.URLS[1]])
            c.baidu(day)
            self.assertEqual(query.call_count,5)
            query.side_effect = TimeoutError()
            self.assertEqual(c.baidu(day+dt.timedelta(days=1))['status'],'request_failed')
            self.assertEqual(query.call_count,6)
            query.side_effect = None
            query.return_value = c.URLS
            self.assertEqual(len(c.baidu(day+dt.timedelta(days=2))['matches']),6)
            self.assertEqual(query.call_count,7)
