import base64
import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from subprocess import CompletedProcess

from vpn_check import measure, run, tunnel
from vpn_config import parse, public_ips, request_subscription, Node
from vpn_report import save


def config(port=443, tag="vpn", address="8.8.8.8"):
    return {"protocol": "vless", "tag": tag, "streamSettings": {"security": "tls"}, "settings": {"vnext": [{
        "address": address, "port": port, "users": [{"id": "test-key", "encryption": "none"}]}]}}


class ConfigTests(unittest.TestCase):
    def test_base64_and_json(self):
        line = b"vless://test@8.8.8.8:443?security=tls#Name"
        for data in (line, base64.b64encode(line)):
            group, = parse(data)
            self.assertEqual(group.name, "Name")
            self.assertFalse(group.nodes[0].error)
        source = {"remarks": "Original", "outbounds": [config(), config(tag="copy"),
                                                       {"protocol": "freedom"}]}
        one, two = parse(json.dumps([source, source]).encode())
        self.assertEqual(one.name, "Original")
        self.assertEqual(len(two.nodes), 1)
        self.assertEqual(source["outbounds"][0]["tag"], "vpn")

    def test_chain_balancer_and_block(self):
        entry = config(tag="pool-main")
        entry["streamSettings"]["sockopt"] = {"dialerProxy": "hop"}
        source = {"outbounds": [entry, config(tag="hop"), config(tag="private", address="127.0.0.1")],
                  "routing": {"balancers": [{"tag": "group", "selector": ["pool-"]}]}}
        nodes = parse(json.dumps(source).encode())[0].nodes
        self.assertEqual(len(nodes[0].outbounds), 2)
        self.assertEqual(nodes[0].outbounds[0]["streamSettings"]["sockopt"]["dialerProxy"],
                         nodes[0].outbounds[1]["tag"])
        self.assertIn("приватный", nodes[2].error)
        self.assertEqual(len(nodes[3].outbounds), 2)
        self.assertEqual(nodes[3].balancer["selector"], [nodes[3].outbounds[0]["tag"]])

    def test_reject_private_dns_results(self):
        with patch("socket.getaddrinfo", return_value=[
            (0, 0, 0, "", ("8.8.8.8", 443)), (0, 0, 0, "", ("169.254.169.254", 443))
        ]), self.assertRaises(ValueError):
            public_ips("example.org", 443)

    def test_subscription_headers_and_http_errors(self):
        for status in (401, 403, 404, 429):
            with patch("vpn_config.public_ips", return_value=["8.8.8.8"]), patch(
                "vpn_config.subprocess.run", return_value=CompletedProcess([], 0, f"\n{status}".encode())
            ) as curl, self.assertRaisesRegex(ValueError, str(status)):
                request_subscription("https://example.net/export", "test-token")
            self.assertIn("TestVPN/1.0", curl.call_args.args[0])
            self.assertIn(b"Authorization: Bearer test-token", curl.call_args.kwargs["input"])
            self.assertNotIn("test-token", curl.call_args.args[0])

    def test_happ_profile_requires_registered_hwid(self):
        with patch("vpn_config.public_ips", return_value=["8.8.8.8"]), patch(
            "vpn_config.subprocess.run", return_value=CompletedProcess([], 0, b"example\n200")
        ) as curl:
            with self.assertRaisesRegex(ValueError, "HWID"):
                request_subscription("https://example.net/export", happ_version="3.1.2")
            with self.assertRaisesRegex(ValueError, "HWID"):
                request_subscription("https://example.net/export", happ_version="3.1.2",
                                     hwid="invalid\nheader")
            curl.assert_not_called()
            self.assertEqual(request_subscription("https://example.net/export", happ_version="3.1.2",
                                                  hwid="registered-test-device"), b"example")
            self.assertIn("Happ/3.1.2", curl.call_args.args[0])
            self.assertIn(b"X-App-Version: 3.1.2", curl.call_args.kwargs["input"])
            self.assertIn(b"X-HWID: registered-test-device", curl.call_args.kwargs["input"])
            self.assertNotIn("registered-test-device", curl.call_args.args[0])

    def test_redact_and_no_source_in_exports(self):
        source = {"remarks": "test-key <script>", "outbounds": [config()]}
        name = parse(json.dumps(source).encode())[0].name
        groups = [{"name": name, "nodes": [{"name": "node", "status": "skipped",
                   "latency": None, "speed": None, "sites": {}, "detail": ""}]}]
        with tempfile.TemporaryDirectory() as directory:
            paths = save(groups, "extended", Path(directory) / "report.html")
            self.assertIn("&lt;script&gt;", paths[0].read_text())
            self.assertNotIn("test-key", "".join(path.read_text() for path in paths))
            self.assertNotIn("node", paths[2].read_text().replace('"nodes"', "").replace('"node"', ""))


class RuntimeTests(unittest.TestCase):
    def test_partial_sites_and_median(self):
        from contextlib import nullcontext
        stop = threading.Event()
        node = Node("fixture", [])
        for mode, samples, expected in [
            ("quick", [(20, ""), (50, ""), (30, "")], ("ok", 30)),
            ("extended", [(20, ""), (None, "HTTP 403"), (50, "")], ("partial", 35)),
        ]:
            with patch("vpn_check.tunnel", return_value=nullcontext((1, None))), patch(
                "vpn_check.probe", side_effect=samples
            ) as probe:
                row = measure("xray", node, mode, stop)
            self.assertEqual((row["status"], row["latency"]), expected)
            self.assertEqual(probe.call_count, 3)

    def test_same_route_measured_once_across_groups(self):
        item = {"outbounds": [config()]}
        groups = parse(json.dumps([item, item]).encode())
        outcome = {"name": "first", "status": "ok", "latency": 10, "speed": None,
                   "sites": {}, "detail": ""}
        with patch("vpn_check.measure", return_value=outcome) as measure_call, patch(
            "vpn_check.speed_test", return_value=(20, "")
        ) as speed_call, patch("vpn_check.progress"):
            report = run("xray", groups, "extended", {(0, 0), (1, 0)}, 4)
        self.assertEqual(measure_call.call_count, 1)
        self.assertEqual(speed_call.call_count, 1)
        self.assertEqual([group["nodes"][0]["speed"] for group in report], [20, 20])

    @unittest.skipUnless(os.environ.get("TESTVPN_XRAY"), "Set TESTVPN_XRAY to test the real binary")
    def test_real_xray_socks_and_cleanup(self):
        xray = os.environ["TESTVPN_XRAY"]
        node = parse(json.dumps({"outbounds": [config()]}).encode())[0].nodes[0]
        with self.assertRaises(KeyboardInterrupt):
            with tunnel(xray, node, threading.Event()) as (port, _):
                with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
                    sock.sendall(b"\x05\x01\x00")
                    self.assertEqual(sock.recv(2), b"\x05\x00")
                raise KeyboardInterrupt
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1)


if __name__ == "__main__":
    unittest.main()
