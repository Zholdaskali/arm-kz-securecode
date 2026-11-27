from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from dojo_client import Client, DojoError


class DojoClientTests(unittest.TestCase):
    def test_refuses_remote_plaintext_and_credentials_in_url(self):
        for url in ('http://dojo.example', 'https://user:pass@dojo.example', 'https://dojo.example?token=x'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                Client(url, 'test-token')

    def test_redirect_does_not_forward_authorization(self):
        visited = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_GET(self):
                visited.append(self.path)
                self.send_response(302)
                self.send_header('Location', '/unexpected')
                self.end_headers()
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            client = Client('http://127.0.0.1:' + str(server.server_port), 'test-token')
            with self.assertRaises(DojoError):
                client.request('products/')
            self.assertEqual(visited, ['/api/v2/products/'])
        finally:
            server.shutdown()
            server.server_close()
            worker.join()

class UploadNameTests(unittest.TestCase):
    def test_unsafe_upload_filename_is_rejected_before_network(self):
        from dojo_client import Client
        client=Client('http://127.0.0.1:8088','synthetic-token')
        with self.assertRaises(ValueError):client.request('import-scan/','POST',{},upload=b'<xml/>',upload_name='x\r\nBad: header')
