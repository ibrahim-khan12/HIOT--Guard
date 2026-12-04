import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from config import CAPTURE_ROLES
from module2.live import Live
from module2.store import Store


class CaptureContextTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.manifest = self.root / 'manifest.json'
        self.sources = [*CAPTURE_ROLES, 'burst_a', 'burst_b', 'scenario_service', 'arp_observer']
        self.data = dict(complete=True, server='http://192.168.209.142', project_id='project',
                         links={s: s+'-link' for s in self.sources}, capture_sources=self.sources)
        self.store = Store(self.root / 'monitoring.sqlite3')
        self.live = Live(self.store, self.root, lambda: None, self.manifest)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_declared_scenario_sources_and_stream_identity(self):
        self.manifest.write_text(json.dumps(self.data))
        with patch('module2.live.GNS3'), patch('module2.live.threading.Thread'), patch('module2.live.archive_processed'):
            self.live.start()
        self.assertEqual(set(self.live.spools), set(self.sources))
        self.live.streams = dict.fromkeys(self.sources)
        self.live.stream_epochs = dict.fromkeys(self.sources, 1)
        context = self.live.capture_context()
        self.assertEqual(context['project_id'], 'project')
        self.assertEqual(context['links'], self.data['links'])
        self.assertEqual(set(context['streams']), set(self.sources))
        self.assertTrue(context['recording_instance'])
        self.assertEqual(context['scope'], self.live.scope)

    def test_invalid_source_declarations_fail_before_starting_readers(self):
        for sources in (self.sources+['burst_a'], self.sources+['missing-link'], ['burst_a']):
            self.manifest.write_text(json.dumps(dict(self.data, capture_sources=sources)))
            with self.assertRaisesRegex(ValueError, 'Capture sources'):
                self.live.start()
        self.assertFalse(self.live.running)
