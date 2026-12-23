"""Publisher tests with a persistent, paginated Cloudflare stub."""
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import publish as dns

ROOT = dns.ROOTS["beacon"]
ACTIVE = "a" * 26 + "." + ROOT
OLD = "b" * 26 + "." + ROOT
NEW = "c" * 26 + "." + ROOT
START = 1_800_000_000
DUE = START + 48 * 3600
MARK = dns.MARKER + str(START)
NEXT = {ROOT: "enrtree-root:v1 seq=52 sig=new", NEW: "enr:new"}


class PublisherTest(unittest.TestCase):
    def setUp(self):
        self.rows = {}
        self.writes = []
        self.full = False
        self.add(ROOT, "enrtree-root:v1 seq=50 sig=old")
        self.add(ACTIVE, "enr:active")
        self.add(OLD, "enr:old")
        self.enterContext(patch.object(dns, "api", self.api))
        self.unused = self.enterContext(patch.object(dns, "unused_children", return_value={OLD}))
        self.clock = self.enterContext(patch.object(dns.time, "time", return_value=START))

    def add(self, name, value, comment=None):
        self.rows[name] = dict(id=name, name=name, type="TXT", content=dns.quoted(value), comment=comment)

    def api(self, path, method="GET", body=None):
        if path.startswith("/zones?"):
            return {"result": [{"name": dns.ZONE, "id": "zone"}]}
        if "?" in path:
            page = int(parse_qs(urlsplit(path).query)["page"][0])
            rows = list(self.rows.values())
            return {"result": rows[page-1:page], "result_info": {"page": page, "total_pages": len(rows)}}
        key = path.split("/")[-1]
        if method == "GET":
            return {"result": self.rows[key].copy()}
        if method == "POST":
            if self.full:
                raise SystemExit("Record quota exceeded")
            key = body["name"]
            self.rows[key] = dict(body, id=key)
        elif method == "PATCH":
            self.rows[key].update(body)
        elif method == "DELETE":
            del self.rows[key]
            self.full = False
        self.writes.append((method, key))

    def test_quota_recovery_and_grace_boundary(self):
        self.full = True
        for timestamp in (START, DUE - 1):
            self.clock.return_value = timestamp
            with self.assertRaisesRegex(SystemExit, "quota"):
                dns.publish(NEXT, "beacon")
            self.assertEqual(self.rows[OLD]["comment"], MARK)
            self.assertEqual(self.writes, [("PATCH", OLD)])
        self.clock.return_value = DUE
        dns.publish(NEXT, "beacon")
        self.assertEqual(self.writes[1:], [("DELETE", OLD), ("POST", NEW), ("PATCH", ROOT)])
        self.assertIn(ACTIVE, self.rows)

    def test_reset_when_referenced_again(self):
        self.rows[OLD]["comment"] = MARK
        self.clock.return_value = DUE
        self.unused.return_value = set()
        dns.publish(None, "beacon")
        self.assertFalse(self.rows[OLD]["comment"])
        self.unused.return_value = {OLD}
        dns.publish(None, "beacon")
        self.assertEqual(self.rows[OLD]["comment"], dns.MARKER + str(DUE))

    def test_protect_pending_and_skip_operator_comments(self):
        self.add(NEW, NEXT[NEW], MARK)
        self.rows[OLD]["comment"] = "operator note"
        self.unused.return_value = {OLD, NEW}
        self.clock.return_value = DUE
        dns.publish(NEXT, "beacon")
        self.assertEqual(self.writes, [("PATCH", NEW), ("PATCH", ROOT)])
        self.assertEqual(self.rows[OLD]["comment"], "operator note")

    def test_cleanup_only_and_tree_isolation(self):
        self.rows[OLD]["comment"] = MARK
        self.clock.return_value = DUE
        self.add("d" * 26 + "." + dns.ROOTS["execution"], "enr:other", MARK)
        self.add("e" * 26 + "." + ROOT, "site-verification", MARK)
        self.add("other." + ROOT, "enr:other", MARK)
        dns.publish(None, "beacon")
        self.assertEqual(set(self.unused.call_args.args[0]), {ROOT, ACTIVE, OLD})
        self.assertEqual(self.writes, [("DELETE", OLD)])

    def test_no_delete_if_verification_fails(self):
        self.rows[OLD]["comment"] = MARK
        self.clock.return_value = DUE
        self.unused.return_value = None
        with self.assertRaisesRegex(SystemExit, "verified"):
            dns.publish(None, "beacon")
        self.assertEqual(self.writes, [])
        dns.publish(NEXT, "beacon")
        self.assertEqual(self.writes, [("POST", NEW), ("PATCH", ROOT)])

    def test_recheck_before_delete(self):
        for changed in (ROOT, OLD):
            with self.subTest(changed=changed):
                self.rows[OLD]["comment"] = MARK
                self.clock.return_value = DUE

                def concurrent_change(*args):
                    self.rows[changed]["modified_on"] = "changed"
                    return {OLD}

                self.unused.side_effect = concurrent_change
                with self.assertRaisesRegex(SystemExit, "changed"):
                    dns.publish(None, "beacon")
                self.assertEqual(self.writes, [])

    def test_refuse_rollback_before_cleanup(self):
        with self.assertRaisesRegex(SystemExit, "newer"):
            dns.publish({ROOT: "enrtree-root:v1 seq=49 sig=older"}, "beacon")
        self.assertEqual(self.writes, [])
