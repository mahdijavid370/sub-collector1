"""تست‌های آفلاین collector؛ هیچ شبکه‌ای لازم نیست."""

import base64
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import collector  # noqa: E402

UUID = "123e4567-e89b-12d3-a456-426614174000"
UUID2 = "123e4567-e89b-12d3-a456-426614174001"

VMESS_JSON = {
    "v": "2", "ps": "old name", "add": "vm.example.com", "port": "443",
    "id": UUID, "aid": "0", "scy": "auto", "net": "ws", "type": "none",
    "host": "cdn.example.com", "path": "/ws", "tls": "tls",
    "sni": "vm.example.com",
}

LINKS = [
    f"vless://{UUID}@vl.example.com:443?security=reality&sni=a.com"
    f"&fp=chrome&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=ab&type=tcp&flow=xtls-rprx-vision#V1",
    "vmess://" + base64.b64encode(
        json.dumps(VMESS_JSON).encode()).decode(),
    "trojan://secret@tr.example.com:443?sni=tr.example.com&type=ws"
    "&path=%2Ftr#T1",
    "ss://" + base64.urlsafe_b64encode(
        b"aes-256-gcm:pw123").decode().rstrip("=")
    + "@ss.example.com:8388#S1",
    # قالب قدیمی ss
    "ss://" + base64.b64encode(
        b"chacha20-ietf-poly1305:pw@ss2.example.com:443").decode() + "#S2",
    "hysteria2://authpass@hy.example.com:443?sni=hy.example.com#H1",
    "hy2://authpass@hy2.example.com:8443?insecure=1#H2",
    f"tuic://{UUID}:pw@tu.example.com:443?congestion_control=bbr"
    "&alpn=h3&sni=tu.example.com#TU1",
    "wireguard://AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8%3D@wg.example.com:51820"
    "?publickey=ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8%3D&address=172.16.0.2%2F32#W1",
    "socks5://user:pass@so.example.com:1080#SO1",
    "anytls://pw@at.example.com:443?sni=at.example.com#A1",
    "ssr://" + base64.urlsafe_b64encode(
        ("ssr.example.com:443:origin:aes-256-cfb:plain:"
         + base64.urlsafe_b64encode(b"pw").decode()).encode()
    ).decode().rstrip("="),
    f"vless://{UUID2}@vl2.example.com:8443?security=tls&type=grpc"
    "&serviceName=grpc#V2",
]


class ParseTests(unittest.TestCase):
    def test_all_protocols_parse(self):
        protocols = []
        for link in LINKS:
            cfg = collector.parse_config(link)
            self.assertIsNotNone(cfg, link[:40])
            protocols.append(cfg.protocol)
        self.assertEqual(
            protocols,
            ["vless", "vmess", "trojan", "ss", "ss", "hysteria2",
             "hysteria2", "tuic", "wireguard", "socks", "anytls", "ssr",
             "vless"])

    def test_invalid_rejected(self):
        for bad in ["vless://not-a-uuid@x.com:443",
                    "trojan://@x.com:443",
                    "ss://@@@",
                    "unknown://a@b.com:443",
                    "https://example.com/page",
                    # کانفیگ نمایشی پنل: localhost با UUID صفر
                    "vless://00000000-0000-0000-0000-000000000000"
                    "@127.0.0.1:443?encryption=none&type=tcp#fake"]:
            self.assertIsNone(collector.parse_config(bad), bad)

    def test_extract_from_base64_and_text(self):
        plain = "\n".join(LINKS)
        wrapped = base64.b64encode(plain.encode()).decode()
        self.assertEqual(len(collector.extract_links(wrapped)), len(LINKS))
        embedded = f"header junk\n{plain}\nfooter"
        self.assertEqual(len(collector.extract_links(embedded)), len(LINKS))


class CollectTests(unittest.TestCase):
    def test_dedupe_ignores_remark_and_interleaves(self):
        dup = LINKS[0].split("#")[0] + "#different-name"
        body = "\n".join(LINKS + [dup])
        configs, stats = collector.collect(
            ["https://example.com/sub"], fetcher=lambda url: body)
        self.assertEqual(stats["total"], len(LINKS))
        self.assertEqual(stats["duplicates_removed"], 1)
        # یکی‌درمیان: دو تای اول از دو پروتکل متفاوت‌اند
        self.assertNotEqual(configs[0].protocol, configs[1].protocol)
        # نام‌گذاری یکدست
        self.assertIn("JAVID-001-VLESS", configs[0].link)

    def test_failed_source_does_not_kill_others(self):
        bodies = iter([None, "\n".join(LINKS)])
        configs, stats = collector.collect(
            ["https://a.example/sub", "https://b.example/sub"],
            fetcher=lambda url: next(bodies))
        self.assertEqual(stats["sources_ok"], 1)
        self.assertEqual(stats["sources_failed"], 1)
        self.assertEqual(len(configs), len(LINKS))


class FinalJsonTests(unittest.TestCase):
    def test_final_json_has_all_xray_protocols(self):
        configs, stats = collector.collect(
            ["https://example.com/sub"],
            fetcher=lambda url: "\n".join(LINKS))
        final, count = collector.generate_final_json(configs, 300, stats)
        protocols = [o["protocol"] for o in final["outbounds"]]
        # tuic/ssr/anytls در Xray نیستند؛ بقیه باید باشند
        for expected in ["vless", "vmess", "trojan", "shadowsocks",
                         "hysteria", "wireguard", "socks"]:
            self.assertIn(expected, protocols)
        self.assertEqual(count, len(LINKS) - 3)
        self.assertIn("observatory", final)
        balancer = final["routing"]["balancers"][0]
        self.assertEqual(balancer["strategy"]["type"], "leastPing")
        self.assertTrue(balancer["fallbackTag"].startswith("proxy-"))

    def test_write_outputs(self):
        configs, stats = collector.collect(
            ["https://example.com/sub"],
            fetcher=lambda url: "\n".join(LINKS))
        with tempfile.TemporaryDirectory() as tmp:
            full = collector.write_outputs(configs, stats, 300, tmp)
            self.assertEqual(full["total"], len(LINKS))
            with open(os.path.join(tmp, "javidsub")) as fh:
                self.assertEqual(len(fh.read().strip().splitlines()),
                                 len(LINKS))
            # final_sub.txt کانفیگ واحد JSON با انتخاب خودکار است.
            with open(os.path.join(tmp, "final_sub.txt")) as fh:
                final_sub = json.load(fh)
            self.assertIn("observatory", final_sub)
            # قالب قدیمی vnext/servers در Xray جدید حذف شده است.
            for outbound in final_sub["outbounds"]:
                self.assertNotIn("vnext", outbound.get("settings", {}))
                self.assertNotIn("servers", outbound.get("settings", {}))
            with open(os.path.join(
                    tmp, "json_configs", "final_xray.json")) as fh:
                self.assertEqual(json.load(fh), final_sub)
            with open(os.path.join(
                    tmp, "json_configs", "all_configs_b64.txt")) as fh:
                decoded = base64.b64decode(fh.read()).decode()
            self.assertIn("tuic://", decoded)
            self.assertIn("trojan://", decoded)


if __name__ == "__main__":
    unittest.main()
