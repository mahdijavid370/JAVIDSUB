"""Integration tests for real HTTP latency measurement."""

import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

from process import measure_subscription_fetch


DELAY_SECONDS = 0.20
SUBSCRIPTION_BODY = b"vless://test-user@example.com:443?security=tls#latency-test\n"


class DelayedSubscriptionHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Deliberately delay the real local HTTP response. The client measures
        # elapsed time with the same Requests/socket path used in production.
        time.sleep(DELAY_SECONDS)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(SUBSCRIPTION_BODY)))
        self.end_headers()
        self.wfile.write(SUBSCRIPTION_BODY)

    def log_message(self, format, *args):
        pass


class RealDelayIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DelayedSubscriptionHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/subscription"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_measures_real_http_delay_and_reports_breakdown(self):
        with requests.Session() as session:
            content, metrics = measure_subscription_fetch(session, self.url)

        self.assertIn("vless://test-user@", content)
        self.assertEqual(metrics["status_code"], 200)
        self.assertGreater(metrics["bytes"], 0)
        # Allow scheduling jitter while ensuring the deliberate server delay
        # is observed by the actual HTTP client timing path.
        self.assertGreaterEqual(metrics["ttfb_ms"], 150.0)
        self.assertGreaterEqual(metrics["request_ms"], 150.0)
        self.assertGreaterEqual(metrics["total_ms"], metrics["request_ms"])
        self.assertGreaterEqual(metrics["decode_ms"], 0.0)

    def test_reports_positive_elapsed_time_for_completed_request(self):
        with requests.Session() as session:
            _, metrics = measure_subscription_fetch(session, self.url)

        self.assertGreater(metrics["total_ms"], 0.0)
        self.assertGreater(metrics["ttfb_ms"], 0.0)


if __name__ == "__main__":
    unittest.main()
