import shutil
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wendy import storage
from wendy.traffic_analysis import analyze_traffic
from wendy.traffic_capture import TrafficCapture


class _SocketEndpoints:
    def __init__(self, server_port=80):
        self.server_port = server_port

    def getsockname(self):
        return ("192.0.2.10", 45678)

    def getpeername(self):
        return ("93.184.215.14", self.server_port)


class TrafficTests(unittest.TestCase):
    def test_proxy_stream_creates_bounded_pcap(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = TrafficCapture(Path(tmp) / "traffic.pcap", limit=400)
            flow = capture.open_stream(_SocketEndpoints())
            capture.record(flow, True, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            capture.record(flow, False, b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")
            result = capture.close()
            self.assertEqual(result["flows"], 1)
            self.assertTrue(result["truncated"])
            self.assertLessEqual(result["bytes"], 400)
            self.assertEqual(Path(result["path"]).read_bytes()[:4], b"\xd4\xc3\xb2\xa1")

    @unittest.skipUnless(shutil.which("zeek") and shutil.which("suricata"),
                         "Zeek and Suricata are installed in the Docker image")
    def test_real_engines_trigger_on_captured_http(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = TrafficCapture(Path(tmp) / "traffic.pcap")
            flow = capture.open_stream(_SocketEndpoints())
            capture.record(flow, True, b"GET /test HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            capture.record(flow, False, b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            local_rules = Path(tmp) / "local.rules"
            local_rules.write_text('alert http any any -> any any (msg:"Wendy custom path test"; flow:established,to_server; http.uri; content:"/test"; sid:9000099; rev:1;)\n')
            local_script = Path(tmp) / "local.zeek"
            local_script.write_text('''@load base/frameworks/notice
module WendyTest;
export { redef enum Notice::Type += { HTTP_Get }; }
event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
    { if ( method == "GET" ) NOTICE([$note=HTTP_Get, $conn=c, $msg="Custom GET observed"]); }
''')
            with patch.dict("os.environ", {"SURICATA_LOCAL_RULES": str(local_rules),
                                        "ZEEK_LOCAL_SCRIPT": str(local_script)}):
                result = analyze_traffic(capture.close())
            self.assertEqual(result["status"], "completed", result)
            self.assertGreater(result["zeek"]["counts"].get("http", 0), 0, result)
            self.assertGreater(result["zeek"]["counts"].get("notice", 0), 0, result)
            self.assertTrue(any(item.get("note") == "WendyTest::HTTP_Get" for item in
                                result["zeek"]["logs"].get("notice", [])), result)
            self.assertTrue(any(alert["signature_id"] == 9000001 for alert in result["suricata"]["alerts"]), result)
            self.assertTrue(any(alert["signature_id"] == 9000099 for alert in result["suricata"]["alerts"]), result)

    @unittest.skipUnless(shutil.which("zeek") and shutil.which("suricata"),
                         "Zeek and Suricata are installed in the Docker image")
    def test_suricata_observes_tls_on_nonstandard_port(self):
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(
            incoming, outgoing, server_hostname="example.com")
        with self.assertRaises(ssl.SSLWantReadError):
            client.do_handshake()
        with tempfile.TemporaryDirectory() as tmp:
            capture = TrafficCapture(Path(tmp) / "traffic.pcap")
            flow = capture.open_stream(_SocketEndpoints(8443))
            capture.record(flow, True, outgoing.read())
            result = analyze_traffic(capture.close())
            self.assertEqual(result["suricata"]["status"], "completed", result)
            self.assertTrue(any(alert["signature_id"] == 9000002 and alert["dest_port"] == 8443
                                for alert in result["suricata"]["alerts"]), result)

    def test_traffic_findings_are_reported_and_searchable(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_dir, old_db = storage.DATA_DIR, storage.DB_PATH
            try:
                storage.DATA_DIR = Path(tmp)
                storage.DB_PATH = Path(tmp) / "scans.sqlite3"
                storage.init_db()
                scan_id = storage.queue_scan("https://example.com/", "example.com")
                traffic = {"version": 1, "status": "completed", "capture": {"flows": 1},
                           "zeek": {"counts": {"notice": 1}, "logs": {"notice": [
                               {"note": "Wendy::HTTP_Server_Error", "msg": "HTTP 503 response observed"}]}},
                           "suricata": {"alert_count": 1, "alerts": [
                               {"signature_id": 9000001, "signature": "Wendy HTTP GET observed",
                                "src_ip": "192.0.2.10", "dest_ip": "93.184.215.14"}]}}
                storage.update_scan(scan_id, traffic_json=traffic)
                self.assertEqual(storage.get_scan(scan_id)["traffic"]["suricata"]["alert_count"], 1)
                self.assertEqual(storage.list_scans()[0]["traffic_alert_count"], 2)
                self.assertEqual(storage.list_scans("suricata:Wendy HTTP GET observed")[0]["id"], scan_id)
                self.assertEqual(storage.list_scans("zeek:HTTP 503 response observed")[0]["id"], scan_id)
            finally:
                storage.DATA_DIR, storage.DB_PATH = old_dir, old_db
