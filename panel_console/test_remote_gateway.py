import unittest

from panel_console import remote_gateway as bridge


class RemoteGatewayTests(unittest.TestCase):
    def test_route_boundary(self):
        for path in ('/', '/api/live', '/module/1/api/status', '/module/4/api/assets/a/classification', '/module/5/api/alerts/2'):
            self.assertTrue(bridge.allowed(path), path)
        for path in ('/api/action', '/module/1/api/stop', '/module/2/api/export.jsonl', '/../../config.py', '//evil.example/', '/module/5/api/alerts/2/resolve'):
            self.assertFalse(bridge.allowed(path), path)

    def test_recursive_secret_removal(self):
        self.assertEqual(bridge.scrub({'project': {'management_token': 'secret', 'name': 'Hospital'}, 'items': [{'password': 'secret', 'frames': [7]}]}),
                         {'project': {'name': 'Hospital'}, 'items': [{'frames': [7]}]})


if __name__ == '__main__':
    unittest.main()
