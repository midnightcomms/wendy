"""Browser evidence keeps useful provenance without retaining request secrets."""

import json
import unittest
from types import SimpleNamespace

from wendy.browser_observations import BrowserObservations, body_fields, safe_message, safe_url


class BrowserObservationTests(unittest.TestCase):
    def test_frames_workers_and_websocket_counts_omit_payloads(self):
        class Emitter:
            def __init__(self, url):
                self.url, self.handlers = url, {}

            def on(self, name, handler):
                self.handlers[name] = handler

            def emit(self, name, value):
                self.handlers[name](value)

        class Frame:
            url = "https://site.example/frame?token=private"
            name = "checkout"
            parent_frame = None

        evidence = BrowserObservations()
        frame = Frame()
        evidence.frame_navigated(frame)
        evidence.frame_detached(frame)
        worker = Emitter("https://site.example/worker.js?token=private")
        evidence.worker(worker)
        worker.emit("close", worker)
        socket = Emitter("wss://site.example/socket?token=private")
        evidence.websocket(socket)
        socket.emit("framesent", "secret")
        socket.emit("framereceived", b"private")
        socket.emit("close", socket)
        report = evidence.report()
        self.assertEqual(report["frames"][0]["navigations"], 1)
        self.assertTrue(report["frames"][0]["detached"])
        self.assertTrue(report["workers"][0]["closed"])
        self.assertEqual(report["websockets"][0]["sent_frames"], 1)
        self.assertEqual(report["websockets"][0]["received_bytes"], 7)
        self.assertNotIn("secret", json.dumps(report))
        self.assertNotIn("private", json.dumps(report))

    def test_request_provenance_and_redaction(self):
        evidence = BrowserObservations()
        evidence.request({"requestId": "1", "frameId": "frame-1",
                          "documentURL": "https://site.example/?session=private", "type": "Fetch",
                          "request": {"url": "https://api.example/v1/lookup?token=secret&item=42",
                                      "method": "POST", "headers": {"Content-Type": "application/json"},
                                      "postData": '{"operationName":"LookupUser","apiKey":"secret","variables":{"id":42}}'},
                          "initiator": {"type": "script", "stack": {"callFrames": [{
                              "url": "https://site.example/app.js?key=private", "lineNumber": 17,
                              "functionName": "fetchUser"}]}}})
        evidence.response({"requestId": "1", "response": {"status": 200, "protocol": "h2"}})
        evidence.response_body(SimpleNamespace(url="https://api.example/v1/lookup?token=secret&item=42", method="POST"),
                               b'{"user":{"id":42},"accessToken":"secret"}', "application/json")
        evidence.request({"requestId": "1", "redirectResponse": {"status": 302},
                          "request": {"url": "https://api.example/v2/lookup?token=another", "method": "GET"},
                          "initiator": {"type": "other"}})
        first, second = evidence.report()["requests"]
        self.assertEqual(first["query_fields"], ["item", "token"])
        self.assertEqual(first["body_fields"], ["apiKey", "operationName", "variables"])
        self.assertEqual(first["operation"], "LookupUser")
        self.assertEqual((first["initiator_function"], first["initiator_line"]), ("fetchUser", 17))
        self.assertEqual(first["status"], 200)
        self.assertEqual(first["response_fields"], ["accessToken", "user"])
        self.assertEqual(second["redirect_from"], first["url"])
        self.assertNotIn("secret", json.dumps(evidence.report()))
        self.assertNotIn("private", json.dumps(evidence.report()))

    def test_diagnostics_and_field_parsing(self):
        evidence = BrowserObservations()
        evidence.request({"requestId": "f", "request": {"url": "https://site.example/missing?auth=private", "method": "GET"}})
        evidence.failed({"requestId": "f", "errorText": "net::ERR_BLOCKED_BY_CLIENT", "blockedReason": "inspector"})
        evidence.response_extra({"requestId": "f", "blockedCookies": [{"cookie": {"name": "sid", "value": "secret"}, "blockedReasons": ["SecureOnly"]}]})
        evidence.csp([{"directive": "script-src-elem", "blockedURL": "https://cdn.example/a.js?token=secret",
                       "documentURL": "https://site.example/"}])
        report = evidence.report()
        self.assertEqual({item["kind"] for item in report["diagnostics"]},
                         {"request_failed", "cookie_blocked", "csp_violation"})
        self.assertNotIn("secret", json.dumps(report))
        self.assertNotIn("private", json.dumps(report))
        self.assertEqual(body_fields("a=1&b=secret", "application/x-www-form-urlencoded"), (["a", "b"], None))
        self.assertEqual(safe_url("https://user:password@site.example/p?x=secret#fragment"), "https://site.example/p?x")
        self.assertNotIn("secret", safe_message("token=secret at https://site.example/x?k=secret"))


if __name__ == "__main__":
    unittest.main()
