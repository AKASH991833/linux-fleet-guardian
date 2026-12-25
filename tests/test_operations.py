import json
from http.client import HTTPConnection
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from fleetguard import inventory, operations, pulse, web
from fleetguard.store import Store
from fleetguard.transport import Result


class OperationsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(tmp.name)
        self.roles = dict(operator="a"*32, viewer="b"*32, scraper="c"*32)

    def test_credentials(self):
        path = Path(self.store.root, "access.json")
        path.write_text(json.dumps(self.roles))
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            operations.access_file(path)
        path.chmod(0o600)
        self.assertEqual(operations.access_file(path), self.roles)
        for bad in [dict(viewer="a"*32), dict(operator="short"), dict(self.roles, viewer="a"*32)]:
            path.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                operations.access_file(path)

    def test_routes(self):
        srv = web.serve(self.store, port=0, roles=self.roles)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        for path, codes in [("/availability.csv", [200, 200, 403]), ("/metrics", [200, 403, 200]),
                            ("/api/pulse", [200, 403, 403]), ("/availability", [200, 200, 403])]:
            for name, code in zip(["operator", "viewer", "scraper", "other"], codes+[401]):
                conn = HTTPConnection(*srv.server_address, timeout=4)
                conn.request("GET", path, headers={"Authorization": "Bearer "+self.roles.get(name, "x")})
                r = conn.getresponse()
                self.assertEqual(r.status, code)
                r.read()
                conn.close()

    def test_transport_gap_and_counter_reset(self):
        host = inventory.local_host()

        def ok(rx):
            data = dict(cpu_percent=10, memory=dict(used_percent=34), disks=[],
                        services=dict(count=0, states=dict(ssh="active")), network=dict(eth0=[rx, 50]))
            return Result(0, json.dumps(data), "")
        host.transport = Mock(return_value=Mock(run=Mock(side_effect=[
            ok(10), ok(110), ok(3), Result(124, "", "timeout"), ok(90)])))
        poll = pulse.monitor([host], self.store, 15)
        for i, rates in enumerate([{}, {"eth0": [10, 0]}, {}, {}, {}]):
            with patch("fleetguard.pulse.time.time", return_value=100+i*10):
                poll()
                state = pulse.states(self.store)[0]
                self.assertEqual(state["rates"], rates)
        self.assertIn("localhost,service,ssh,4,1,4,100.0,ok", operations.report([state], True))
        self.assertIn("localhost,collector,,5,0,4,80.0,ok", operations.report([state], True))

    def test_correlated_storage(self):
        state, _ = pulse.update({}, [("service", "api", 0, "critical"),
                                     ("disk", "/", 99, "critical")], 1, 1, 60)
        state.update(stale=False)
        self.assertIn("ENOSPC", operations.findings(state)[0])
        state.update(stale=True)
        self.assertNotIn("ENOSPC", operations.findings(state)[0])
