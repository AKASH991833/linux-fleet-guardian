import json
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from unittest.mock import Mock, patch

from fleetguard import collector, inventory, pulse, web
from fleetguard.store import Store
from fleetguard.transport import Result


class PulseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(tmp.name)
        self.host = inventory.local_host()

    def test_profile_validation(self):
        for key, val in (("pulse_services", "nginx;id"), ("pulse_disk", "90 85"),
                         ("pulse_confirm", "0"), ("pulse_paths", "relative")):
            with self.assertRaises(ValueError):
                pulse.profile(inventory.Host("demo", {key: val}))

    def test_limits(self):
        data = dict(cpu_percent=85, memory=dict(used_percent=95),
                    disks=[dict(path="/", used_percent=84.99)], services=dict(states={}))
        rows = list(pulse.readings(data, pulse.profile(self.host)))
        self.assertEqual([r[-1] for r in rows], ["warning", "critical", "ok", "unknown"])

    def test_state_machine(self):
        s = {}
        messages = []
        for t, level in enumerate(["critical", "ok", "warning", "warning", "warning",
                                   "critical", "critical", "ok", "ok"]):
            s, events = pulse.update(s, [("disk", "/", 90, level)], t, 2, 30)
            messages.extend(events)
        self.assertEqual([x[1] for x in messages], ["warning", "critical", "recovered"])

    def test_stale_and_history(self):
        s = {}
        for i in range(130):
            s, _ = pulse.update(s, [("disk", "/", 85, "warning")], i, 2, 30)
        self.assertEqual(len(s["checks"]["disk:/"]["history"]), 120)
        s.update(host="demo", failed=[])
        self.store.write_json("pulse/demo.json", s)
        self.assertIn("STALE", web.dashboard_html(self.store))
        self.assertNotIn("pulse_value", web.metrics_text(self.store))

    @patch("fleetguard.collector.subprocess.run")
    def test_stopped_service(self, run):
        run.side_effect = [Mock(returncode=0, stdout=""), Mock(returncode=3, stdout="inactive\nactive\n")]
        svc = collector.units(["nginx", "ssh"])
        self.assertEqual(svc["count"], 0)
        self.assertEqual(svc["states"], {"nginx": "inactive", "ssh": "active"})

    def test_fleet_isolation(self):
        bad = inventory.Host("offline", {})
        bad.transport = Mock(return_value=Mock(run=Mock(return_value=Result(124, "", "timeout"))))
        self.host.opts["pulse_paths"] = '/,/missing "<abc>'
        refresh = pulse.monitor([bad, self.host], self.store, 15)
        refresh()
        refresh()
        self.assertIn('host="offline",check="collector",target=""} 2', web.metrics_text(self.store))
        self.assertIn('host="localhost",check="disk",target="/"}', web.metrics_text(self.store))
        self.assertIn("&lt;abc&gt;", web.dashboard_html(self.store))
        self.assertNotIn("<abc>", web.dashboard_html(self.store))
        self.assertEqual(len([e for e in self.store.read_jsonl("events.jsonl") if e["host"] == "offline"]), 1)

    def test_http(self):
        pulse.monitor([self.host], self.store, 10)()
        srv = web.serve(self.store, port=0, token="test")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        for path in ["/", "/metrics", "/api/pulse", "/timeline"]:
            for auth in [False, True]:
                conn = HTTPConnection(*srv.server_address, timeout=4)
                conn.request("GET", path, headers={"Authorization": "Bearer test"} if auth else {})
                r = conn.getresponse()
                self.assertEqual(r.status, 200 if auth else 401)
                body = r.read()
                if auth and path == "/api/pulse":
                    self.assertEqual(json.loads(body)[0]["host"], "localhost")
                conn.close()

    def test_pending_not_exported_as_ok(self):
        import time
        s, events = pulse.update({}, [("disk", "/", 99, "critical")], time.time(), 2, 30)
        s.update(host="demo", failed=[])
        self.store.write_json("pulse/demo.json", s)
        self.assertFalse(events)
        self.assertIn("pulse_pending", pulse.metrics(self.store))
        self.assertNotIn("pulse_state", pulse.metrics(self.store))
