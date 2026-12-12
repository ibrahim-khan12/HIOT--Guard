"""Regression checks for closing a quiet GNS3 HTTP packet stream."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import threading
import time
import unittest
from types import SimpleNamespace

from gns3 import PCAPStream


class StreamShutdownTests(unittest.TestCase):
    def test_close_waits_for_interrupted_read_to_unwind(self):
        entered, shutdown, release, closed = (threading.Event() for _ in range(4))
        errors = []

        def read(size):
            entered.set()
            if not shutdown.wait(2) or not release.wait(2):
                raise TimeoutError('Reader did not receive shutdown')
            return b''

        def close_response():
            if not release.is_set():
                raise AssertionError('HTTP buffered file closed while read was active')
            closed.set()

        stream = PCAPStream(SimpleNamespace(close=lambda: None),
                            SimpleNamespace(shutdown=lambda mode: shutdown.set()))
        stream.response = SimpleNamespace(read1=read, close=close_response)

        def capture(operation):
            try:
                operation()
            except BaseException as error:
                errors.append(error)

        reader = threading.Thread(target=capture, args=(lambda: stream.read1(4096),))
        closer = threading.Thread(target=capture, args=(stream.close,))
        reader.start()
        self.assertTrue(entered.wait(2))
        closer.start()
        try:
            self.assertTrue(shutdown.wait(2))
            time.sleep(.02)
            self.assertFalse(closed.is_set())
        finally:
            release.set()
            reader.join(2)
            closer.join(2)
        self.assertFalse(reader.is_alive() or closer.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(closed.is_set())
        self.assertEqual(stream.read1(1), b'')

    def test_server_http_failure_still_propagates(self):
        response = SimpleNamespace(status=503, read=lambda size: b'unavailable', close=lambda: None)
        stream = PCAPStream(SimpleNamespace(getresponse=lambda: response, close=lambda: None),
                            SimpleNamespace(shutdown=lambda mode: None))
        with self.assertRaisesRegex(RuntimeError, 'HTTP 503'):
            stream.read1(1)
        stream.close()

    def test_real_quiet_chunked_stream_stops_without_reader_race(self):
        finish = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'
            def do_GET(self):
                self.send_response(200)
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                self.wfile.write(b'4\r\ndata\r\n')
                self.wfile.flush()
                finish.wait(10)
                self.close_connection = True
            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            for _ in range(20):
                connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=2)
                connection.request('GET', '/')
                transport = connection.sock
                stream = PCAPStream(connection, transport)
                self.assertEqual(stream.read1(4), b'data')
                failures = []
                def read_quiet():
                    try:
                        stream.read1(4)
                    except (OSError, ValueError, http.client.HTTPException):
                        pass  # Expected interrupted transport after intentional shutdown.
                    except BaseException as error:
                        failures.append(error)
                reader = threading.Thread(target=read_quiet)
                reader.start()
                time.sleep(.01)
                stream.close()
                reader.join(2)
                self.assertFalse(reader.is_alive())
                self.assertEqual(failures, [])
        finally:
            finish.set()
            server.shutdown()
            server.server_close()
            worker.join(2)


if __name__ == '__main__':
    unittest.main()
