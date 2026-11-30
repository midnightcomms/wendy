"""End-to-end HTTP proxy coverage for explicit web ports."""

import http.client
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from wendy.network import UnsafeDestination, connect_public, connect_tor, fetch_small_public, start_proxy


class _WebHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://other.example/manifest.webmanifest")
            self.end_headers()
            return
        if self.path == "/slow-manifest":
            self.send_response(200)
            self.send_header("Content-Type", "application/manifest+json")
            self.send_header("Content-Length", "10000")
            self.end_headers()
            for _ in range(20):
                try:
                    self.wfile.write(b"x")
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    break
                time.sleep(0.05)
            return
        body = b"custom port reached"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class WebPortTests(unittest.TestCase):
    def test_http_proxy_connect_tunnel_and_asset_fetch_use_explicit_port(self):
        web = ThreadingHTTPServer(("127.0.0.1", 0), _WebHandler)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        proxy = start_proxy()
        port = web.server_port
        try:
            with patch("wendy.network.public_addresses", return_value=["127.0.0.1"]):
                direct = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=5)
                direct.request("GET", f"http://public.example:{port}/page")
                response = direct.getresponse()
                self.assertEqual((response.status, response.read()), (200, b"custom port reached"))
                direct.close()

                tunnel = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=5)
                tunnel.set_tunnel("public.example", port)
                tunnel.request("GET", "/page")
                response = tunnel.getresponse()
                self.assertEqual((response.status, response.read()), (200, b"custom port reached"))
                tunnel.close()

            def connector(_host, selected_port):
                self.assertEqual(selected_port, port)
                return socket.create_connection(("127.0.0.1", port), timeout=5), "127.0.0.1"

            url, body, content_type = fetch_small_public(
                f"http://public.example:{port}/favicon.ico", connector=connector)
            self.assertEqual((url, body, content_type),
                             (f"http://public.example:{port}/favicon.ico", b"custom port reached", "text/plain"))
            self.assertIn({"host": "public.example", "ip": "127.0.0.1", "port": port}, proxy.connections)
        finally:
            proxy.shutdown()
            proxy.server_close()
            web.shutdown()
            web.server_close()

    def test_invalid_ports_are_rejected_before_connection(self):
        for port in (0, 65536, True):
            with self.subTest(port=port), self.assertRaises(UnsafeDestination):
                connect_public("public.example", port)
            with self.subTest(port=port), self.assertRaises(UnsafeDestination):
                connect_tor("public.example", port, "scan-id")

    def test_manifest_fetch_blocks_cross_origin_redirect_before_connection(self):
        web = ThreadingHTTPServer(("127.0.0.1", 0), _WebHandler)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        port = web.server_port
        contacted = []

        def connector(host, selected_port):
            contacted.append((host, selected_port))
            return socket.create_connection(("127.0.0.1", port), timeout=5), "127.0.0.1"

        try:
            with self.assertRaisesRegex(UnsafeDestination, "Cross-origin"):
                fetch_small_public(f"http://public.example:{port}/redirect", connector=connector,
                                   allowed_origin=f"http://public.example:{port}/",
                                   accept="application/manifest+json")
            self.assertEqual(contacted, [("public.example", port)])
        finally:
            web.shutdown()
            web.server_close()

    def test_manifest_fetch_total_deadline_stops_slow_stream(self):
        web = ThreadingHTTPServer(("127.0.0.1", 0), _WebHandler)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        port = web.server_port

        def connector(_host, _port):
            return socket.create_connection(("127.0.0.1", port), timeout=5), "127.0.0.1"

        started = time.monotonic()
        try:
            with self.assertRaisesRegex(UnsafeDestination, "timed out"):
                fetch_small_public(f"http://public.example:{port}/slow-manifest",
                                   connector=connector, allowed_origin=f"http://public.example:{port}/",
                                   max_duration=0.15)
            self.assertLess(time.monotonic() - started, 0.75)
        finally:
            web.shutdown()
            web.server_close()

    def test_manifest_request_controls_are_rejected_before_connection(self):
        def connector(_host, _port):
            self.fail("Malformed asset URL must not open a connection")

        with self.assertRaisesRegex(UnsafeDestination, "Invalid asset request path"):
            fetch_small_public("http://public.example/manifest\x0bInjected", connector=connector,
                               allowed_origin="http://public.example/")
        with self.assertRaisesRegex(UnsafeDestination, "Invalid request header"):
            fetch_small_public("http://public.example/manifest", connector=connector,
                               allowed_origin="http://public.example/", accept="application/json\r\nX-Extra: yes")
