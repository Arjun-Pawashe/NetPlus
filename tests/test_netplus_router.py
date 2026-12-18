import os
import sqlite3
import struct
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

# Isolate DB in a temporary path before importing engine/server
_tmp_dir = tempfile.mkdtemp(prefix="netplus_test_")
_tmp_db_path = os.path.join(_tmp_dir, "test_network_logs.db")

import db  # noqa: E402
db.DB_PATH = _tmp_db_path

from dns_sinkhole import build_dns_ip_response, build_dns_nxdomain_response, parse_dns_question  # noqa: E402
from firewall_enforcer import WindowsFirewallEnforcer  # noqa: E402
from ml_engine import BandwidthForecaster, DomainNBClassifier, IsolationForestModel, KMeansClusterer, ml_engine  # noqa: E402
from packet_sniffer import CaptivePortalHttpRedirector, extract_http_info, extract_tls_sni  # noqa: E402
from router_poller import TLWR740NPoller  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
import numpy as np  # noqa: E402
import server  # noqa: E402


def _build_dns_query(domain: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def _build_tls_client_hello(sni: str) -> bytes:
    name_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(name_bytes)) + name_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    exts = struct.pack("!H", len(sni_ext)) + sni_ext
    body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + struct.pack("!H", 2) + b"\x13\x01"
        + b"\x01\x00"
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class NetPlusRouterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(server.app)

    def test_dns_parser_and_sinkhole_builders(self):
        q = _build_dns_query("youtube.com", qtype=1)
        parsed = parse_dns_question(q)
        self.assertIsNotNone(parsed)
        tx_id, _, qname, qtype, _, q_end = parsed
        self.assertEqual(tx_id, 0x1234)
        self.assertEqual(qname, "youtube.com")
        self.assertEqual(qtype, 1)

        resp = build_dns_ip_response(q, q_end, "0.0.0.0")
        self.assertEqual(resp[:2], b"\x12\x34")
        self.assertTrue(resp.endswith(b"\x00\x00\x00\x00"))

        nx = build_dns_nxdomain_response(q, q_end)
        self.assertEqual(nx[3] & 0x0F, 3)

    def test_tls_sni_http_and_captive_gateway_ip(self):
        hello = _build_tls_client_hello("leetcode.com")
        self.assertEqual(extract_tls_sni(hello), "leetcode.com")

        http_req = b"GET /index.html HTTP/1.1\r\nHost: moodle.college.edu:80\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14; SM-A515F)\r\n\r\n"
        method, host, ua = extract_http_info(http_req)
        self.assertEqual(method, "GET")
        self.assertEqual(host, "moodle.college.edu")
        self.assertIn("SM-A515F", ua)

        redir = CaptivePortalHttpRedirector(listen_ip="0.0.0.0", gateway_ip="192.168.137.1")
        self.assertEqual(redir.gateway_ip, "192.168.137.1")

    def test_tl_wr740n_html_parser(self):
        sample_html = '''
        <script>
        var hostList = new Array(
            "AA-BB-CC-DD-EE-01", 1, 120, 45,
            "11-22-33-44-55-66", 1, 80, 12
        );
        var wlanPara = new Array(1, "CollegeLab_WiFi", 6);
        </script>
        '''
        stations = TLWR740NPoller.parse_wlan_stations(sample_html)
        self.assertEqual(len(stations), 2)
        self.assertEqual(stations[0]["mac"], "aa:bb:cc:dd:ee:01")
        self.assertEqual(stations[0]["rx_packets"], 120)
        info = TLWR740NPoller.parse_status_info(sample_html)
        self.assertEqual(info["ssid"], "CollegeLab_WiFi")

    def test_firewall_enforcer_dry_run_and_validation(self):
        fw = WindowsFirewallEnforcer(dry_run=True)
        self.assertFalse(fw.block_ip("not-an-ip; calc.exe"))
        self.assertFalse(fw.block_ip("127.0.0.1"))
        fw.sync_quotas({"192.168.137.10", "192.168.137.11"})
        self.assertEqual(fw.get_enforced_ips(), ["192.168.137.10", "192.168.137.11"])
        fw.sync_quotas({"192.168.137.11"})
        self.assertEqual(fw.get_enforced_ips(), ["192.168.137.11"])
        fw.cleanup_all()
        self.assertEqual(fw.get_enforced_ips(), [])

    def test_blocklist_boundary_matching(self):
        server.engine.add_block_rule("x.com", "Social media")
        self.assertTrue(server.engine.is_blocked("x.com", "x.com"))
        self.assertTrue(server.engine.is_blocked("api.x.com", "x.com (Twitter)"))
        self.assertFalse(server.engine.is_blocked("netflix.com", "netflix.com"))
        self.assertFalse(server.engine.is_blocked("dropbox.com", "dropbox.com"))
        server.engine.remove_block_rule("x.com")

    def test_ml_algorithms_unit(self):
        # 1. Domain Naive Bayes Classifier
        clf = DomainNBClassifier().fit()
        self.assertGreater(clf.cv_accuracy, 0.35)
        # Verify generalization on unseen domains not in the seed corpus
        self.assertEqual(clf.predict("my-free-proxy.net")["predicted_category"], "Proxy & Bypass")
        self.assertEqual(clf.predict("campus-learn.edu")["predicted_category"], "Academic & Learning")
        self.assertEqual(clf.predict("super-arcade-games.com")["predicted_category"], "Gaming & Arcade")
        acad = clf.predict("leetcode.com")
        self.assertEqual(acad["predicted_category"], "Academic & Learning")
        self.assertFalse(acad["is_suspicious"])

        vpn = clf.predict("nordvpn.com")
        self.assertEqual(vpn["predicted_category"], "Proxy & Bypass")
        self.assertGreater(vpn["risk_probability"], 0.55)

        dga = clf.predict("x9k2q8z7m4p1w3v5n6.xyz")
        self.assertTrue(dga["is_suspicious"])
        self.assertGreater(dga["entropy"], 3.7)

        # 2. Isolation Forest + JSON round-trip
        rng = np.random.default_rng(7)
        normal = rng.normal(loc=[12, 8.5, 4, 0.01, 0.02, 0.0, 0.0, 2.5], scale=[3, 0.5, 1, 0.01, 0.02, 0.001, 0.01, 0.2], size=(40, 8))
        outlier = np.array([[260, 18.0, 85, 0.55, 0.2, 0.35, 1.0, 4.1]])
        X = np.vstack([normal, outlier])
        iforest = IsolationForestModel(n_trees=48, max_samples=32, seed=42).fit(X)
        scores = iforest.score_samples(X)
        self.assertGreater(scores[-1], float(np.median(scores[:-1])) + 0.15)
        reloaded = IsolationForestModel.from_dict(iforest.to_dict())
        np.testing.assert_allclose(scores, reloaded.score_samples(X), atol=1e-6)

        # 3. K-Means++ Clustering
        devs = np.array([
            [0.85, 0.05, 0.0, 0.0, 0.0, 12.0, 4.0],
            [0.80, 0.10, 0.0, 0.0, 0.0, 11.5, 3.8],
            [0.05, 0.10, 0.70, 0.05, 0.0, 15.0, 5.0],
            [0.05, 0.05, 0.10, 0.45, 0.30, 13.0, 4.5],
        ])
        km = KMeansClusterer(max_k=3, seed=42)
        labels = km.fit_predict(devs)
        self.assertEqual(len(labels), 4)
        self.assertGreaterEqual(len(set(labels.tolist())), 2)

        # 4. Cyclical Ridge Bandwidth Forecaster
        fc = BandwidthForecaster().fit([9, 10, 11, 12, 13, 14, 15, 16], [40, 80, 120, 100, 90, 140, 110, 60], [1e6, 2e6, 4e6, 3e6, 2.5e6, 5e6, 3.5e6, 1.5e6])
        preds = fc.forecast_next_hours(16, horizon=6)
        self.assertEqual(len(preds), 6)
        self.assertTrue(all(p["predicted_requests"] >= 0 for p in preds))

    def test_ml_end_to_end_api_and_live_classification(self):
        # Seed realistic multi-hour traffic into temp DB
        now = datetime.now()
        with sqlite3.connect(db.DB_PATH) as conn:
            for d_offset in range(1, 5):
                day_dt = now - timedelta(days=d_offset)
                for hr in (9, 10, 11, 14, 15):
                    ts = day_dt.replace(hour=hr, minute=15, second=0).strftime("%Y-%m-%d %H:%M:%S")
                    for i in range(6):
                        conn.execute(
                            "INSERT INTO access_logs (timestamp, client_ip, device_name, device_type, domain, clean_site, is_background, category, method, bytes_transferred, status, risk_flag, user_agent) "
                            "VALUES (?, '192.168.137.21', 'Lab PC 21', 'desktop', 'leetcode.com', 'leetcode.com', 0, 'Academic & Learning', 'HTTPS-SNI', 45000, 'Allowed', 'Normal', '')",
                            (ts,),
                        )
                    for i in range(4):
                        conn.execute(
                            "INSERT INTO access_logs (timestamp, client_ip, device_name, device_type, domain, clean_site, is_background, category, method, bytes_transferred, status, risk_flag, user_agent) "
                            "VALUES (?, '192.168.137.22', 'Student Phone 22', 'mobile', 'roblox.com', 'roblox.com', 0, 'Gaming & Arcade', 'DNS', 120000, 'Allowed', 'Restricted Gaming', '')",
                            (ts,),
                        )
            # Inject an anomalous spike right now on 192.168.137.99 with bypass + DGA
            cur_ts = now.strftime("%Y-%m-%d %H:%M:%S")
            for i in range(45):
                conn.execute(
                    "INSERT INTO access_logs (timestamp, client_ip, device_name, device_type, domain, clean_site, is_background, category, method, bytes_transferred, status, risk_flag, user_agent) "
                    "VALUES (?, '192.168.137.99', 'Rogue Laptop', 'laptop', 'k8z3q9m2p7x4w1v6.xyz', 'k8z3q9m2p7x4w1v6.xyz', 0, 'Proxy & Bypass', 'HTTPS-SNI', 900000, 'Blocked', 'Bypass Attempt', '')",
                    (cur_ts,),
                )

        tr = self.client.post("/api/ai/train")
        self.assertEqual(tr.status_code, 200)
        self.assertTrue(tr.json()["ml_status"]["isolation_forest"]["ready"])
        self.assertTrue(tr.json()["ml_status"]["model_persisted"])

        st = self.client.get("/api/ai/status")
        self.assertEqual(st.status_code, 200)
        self.assertGreater(st.json()["domain_classifier"]["vocab_size"], 50)

        pred = self.client.post("/api/ai/predict", json={"domain": "x9k2q8z7m4p1w3v5n6.xyz"})
        self.assertEqual(pred.status_code, 200)
        self.assertTrue(pred.json()["is_suspicious"])

        ai = self.client.get("/api/ai/analysis")
        self.assertEqual(ai.status_code, 200)
        payload = ai.json()
        self.assertGreater(len(payload["anomalies"]), 0)
        self.assertEqual(payload["anomalies"][0]["ip"], "192.168.137.99")
        self.assertGreater(len(payload["device_clusters"]), 0)
        self.assertEqual(len(payload["bandwidth_forecast"]), 6)
        self.assertGreater(len(payload["suspicious_domains"]), 0)

        # Live ML tagging in engine._record_domain_event
        server.engine._record_domain_event("192.168.137.55", "a9k2q8z7m4p1w3v5n6.xyz", "DNS", "", 128)
        with sqlite3.connect(db.DB_PATH) as conn:
            row = conn.execute(
                "SELECT risk_flag FROM access_logs WHERE client_ip='192.168.137.55' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        self.assertIn(row[0], ("ML Suspicious Domain", "Bypass Attempt"))

    def test_api_config_router_status_and_all_core_workflows(self):
        # Pages
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/attendance/register").status_code, 200)

        # Config & Router Status
        r = self.client.get("/api/config")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["mode"], "router_gateway")

        r = self.client.get("/api/router/status")
        self.assertEqual(r.status_code, 200)
        self.assertIn("dns_sinkhole", r.json())
        self.assertIn("firewall", r.json())

        # Blocklist
        self.assertEqual(self.client.post("/api/policy/block", json={"domain": "roblox.com", "reason": "Lab policy"}).status_code, 200)
        self.assertTrue(any(x["domain"] == "roblox.com" for x in self.client.get("/api/policy/rules").json()))
        self.assertEqual(self.client.post("/api/policy/unblock", json={"domain": "roblox.com"}).status_code, 200)

        # Quotas
        self.assertEqual(self.client.post("/api/quota/set", json={"ip": "192.168.137.21", "daily_mb_limit": 500}).status_code, 200)
        self.assertTrue(any(q["ip"] == "192.168.137.21" for q in self.client.get("/api/quota").json()))
        self.assertEqual(self.client.get("/api/quota/enforced").status_code, 200)
        self.assertEqual(self.client.delete("/api/quota/192.168.137.21").status_code, 200)

        # Latency targets
        self.assertEqual(self.client.post("/api/latency/targets", json={"label": "Test", "host": "1.1.1.1", "port": 80}).status_code, 200)
        targets = self.client.get("/api/latency/targets").json()
        self.assertTrue(any(t["label"] == "Test" for t in targets))
        tid = [t["id"] for t in targets if t["label"] == "Test"][0]
        self.assertEqual(self.client.delete(f"/api/latency/targets/{tid}").status_code, 200)

        # Devices, Rename, Report HTML escaping
        server.engine.get_or_create_device("192.168.137.77")
        self.assertEqual(self.client.put("/api/devices/192.168.137.77/rename", json={"name": "<script>alert(1)</script>"}).status_code, 200)
        server.engine._record_domain_event("192.168.137.77", "github.com", "HTTPS-SNI", "", 2048)
        rep = self.client.get("/api/report")
        self.assertEqual(rep.status_code, 200)
        self.assertNotIn("<script>alert(1)</script>", rep.text)
        self.assertIn("&lt;script&gt;", rep.text)

        self.assertEqual(self.client.get("/api/devices").status_code, 200)
        self.assertEqual(self.client.get("/api/devices/192.168.137.77/activity").status_code, 200)
        self.assertEqual(self.client.get("/api/sessions/192.168.137.77").status_code, 200)
        self.assertEqual(self.client.get("/api/logs").status_code, 200)
        self.assertEqual(self.client.get("/api/bandwidth/trend").status_code, 200)
        self.assertEqual(self.client.get("/api/stats").status_code, 200)

        # Session + Student + Attendance
        s_resp = self.client.post("/api/attendance/sessions", json={
            "session_type": "Lab", "title": "CN Lab", "department": "Computer Engineering",
            "year": "TE", "division": "A", "batch": "TE-B1"
        })
        self.assertEqual(s_resp.status_code, 200)
        sid = s_resp.json()["session"]["id"]
        self.assertEqual(s_resp.json()["session"]["department"], "Computer Engineering")

        stu_resp = self.client.post("/api/students", json={
            "mac_address": "aa:bb:cc:11:22:33",
            "prn": "PRN2026001",
            "name": "Aarav Patil",
            "department": "Computer Engineering",
            "year": "TE",
            "division": "A",
            "batch": "TE-B1",
        })
        self.assertEqual(stu_resp.status_code, 200)
        other_stu = self.client.post("/api/students", json={
            "mac_address": "aa:bb:cc:11:22:34",
            "prn": "PRN2026002",
            "name": "Mira Shah",
            "department": "Software Engineering",
            "year": "TE",
            "division": "A",
            "batch": "TE-B1",
        })
        self.assertEqual(other_stu.status_code, 200)
        class_students = self.client.get(
            "/api/students?department=Computer%20Engineering&year=TE&division=A&batch=TE-B1"
        ).json()
        self.assertEqual([student["prn"] for student in class_students], ["PRN2026001"])
        self.assertEqual(self.client.post(
            "/api/attendance/checkin", json={"prn": "PRN2026002", "session_id": sid}
        ).status_code, 422)
        self.assertEqual(self.client.post(
            "/api/attendance/checkin", json={"prn": "PRN2026001", "session_id": sid}
        ).status_code, 200)
        att = self.client.get(f"/api/attendance?session_id={sid}").json()
        self.assertEqual(len(att), 1)
        self.assertEqual(att[0]["prn"], "PRN2026001")
        stats = self.client.get(f"/api/attendance/stats?session_id={sid}").json()
        self.assertEqual(stats["total_registered"], 1)
        self.assertEqual(self.client.post(f"/api/attendance/sessions/{sid}/end").status_code, 200)

        all_scope = self.client.post("/api/attendance/sessions", json={
            "session_type": "Lab", "title": "All TE classes", "year": "TE"
        })
        self.assertEqual(all_scope.status_code, 200)
        all_scope_id = all_scope.json()["session"]["id"]
        all_te_students = self.client.get("/api/students?year=TE").json()
        self.assertEqual(len(all_te_students), 2)
        for student in all_te_students:
            self.assertEqual(self.client.post(
                "/api/attendance/checkin", json={"prn": student["prn"], "session_id": all_scope_id}
            ).status_code, 200)
        self.assertEqual(self.client.post(f"/api/attendance/sessions/{all_scope_id}/end").status_code, 200)

        # Exports (all 4 types + invalid type 400)
        self.assertEqual(self.client.get("/api/export/schema").status_code, 200)
        for dtype in ("traffic_features", "raw_logs", "device_profiles", "attendance_ml"):
            self.assertEqual(self.client.get(f"/api/export/ai-dataset?type={dtype}&format=json").status_code, 200)
            self.assertEqual(self.client.get(f"/api/export/ai-dataset?type={dtype}&format=csv").status_code, 200)
        self.assertEqual(self.client.get("/api/export/ai-dataset?type=invalid_type").status_code, 400)

        # WebSocket endpoint
        with self.client.websocket_connect("/ws") as ws:
            self.assertIsNotNone(ws)


if __name__ == "__main__":
    unittest.main()
