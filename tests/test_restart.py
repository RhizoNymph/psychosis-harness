import unittest

from contract import files
from demo import Scratch, dump


class Restart(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(Scratch())
        self.call = self.t.call
        self.call("init --root research --name Restart --timezone UTC")

    def restart(self, flags=""):
        return self.call("restart " + flags)["result"]

    def test_state_and_work(self):
        initial = self.restart()
        self.assertEqual(initial["curated"]["freshness"], "unversioned")
        self.assertEqual(initial["recent_log"]["count"], 0)
        self.t.operator()
        body = self.call("show STATE --body-only")
        body.update(
            objective="Check the evidence",
            next_actions=[{"action": "Read the method", "reason": "Audit"}],
        )
        write = self.call(
            "state edit STATE --input - --expect-revision 1", stdin=dump(body)
        )
        current = self.restart()
        self.assertEqual(current["curated"]["as_of_transaction"], "TXN-000001")
        self.assertFalse(current["curated"]["stale"])
        self.assertEqual(
            current["curated"]["next_actions"]["items"], ["Read the method"]
        )
        for n in range(8):
            self.call(
                "direction create --input -",
                stdin=dump(
                    {
                        "title": f"Direction {n}",
                        "question": "Which?",
                        "hypothesis": "This",
                        "status": "active" if n < 2 else "proposed",
                    }
                ),
            )
        self.call("experiment create --input fixtures/experiment.toml")
        finding = self.call("template finding --body-only")
        self.call("finding create --input -", stdin=dump(finding))
        before = files(self.t.root)
        report = self.restart()
        self.assertEqual(report["snapshot"], self.call("status")["result"]["snapshot"])
        self.assertTrue(report["curated"]["stale"])
        self.assertEqual(report["directions"]["active"]["count"], 2)
        self.assertEqual(report["directions"]["proposed"]["count"], 6)
        self.assertEqual(report["directions"]["proposed"]["omitted"], 3)
        self.assertEqual(len(self.call("brief")["result"]["active_directions"]), 8)
        self.assertEqual(report["pending_reviews"]["count"], 0)
        self.assertEqual(
            report["unresolved"]["pending_results"]["items"][0]["ref"],
            "EXP-000001.results@1",
        )
        self.assertEqual(
            report["unresolved"]["draft_findings"]["items"][0]["ref"], "FND-000001@1"
        )
        self.assertEqual(report["recent_log"]["items"], [])
        prior = self.restart("--as-of " + write["transaction"])
        self.assertEqual(prior["view"], "historical")
        self.assertEqual(prior["curated"], current["curated"])
        self.assertEqual(prior["directions"]["active"]["count"], 0)
        self.assertEqual(files(self.t.root), before)
        self.call("state refresh --propose")
        self.assertEqual(
            self.restart()["pending_reviews"]["items"][0]["ref"], "PRP-000001@1"
        )

    def test_state_pin_drift(self):
        self.t.operator()
        self.call(
            "direction create --input -",
            stdin=dump(
                {
                    "title": "Study",
                    "status": "active",
                    "question": "Which?",
                    "hypothesis": "This",
                }
            ),
        )
        state = self.call("show STATE --body-only")
        state["active_directions"] = ["DIR-000001@1"]
        self.call("state edit STATE --expect-revision 1 --input -", stdin=dump(state))
        d = self.call("show DIR-000001 --body-only")
        d["title"] = "Revised"
        self.call(
            "direction edit DIR-000001 --expect-revision 1 --input -", stdin=dump(d)
        )
        report = self.restart()
        self.assertEqual(report["curated"]["stale_pins"]["items"], ["DIR-000001@1"])
        self.assertEqual(
            report["directions"]["active"]["items"][0]["ref"], "DIR-000001@2"
        )

    def test_authored_logs_are_bounded_and_pinned(self):
        for n in range(6):
            self.call(
                "log add --input -",
                stdin=dump(
                    {
                        "event": "work",
                        "narrative": str(n) + "λ" * 10000,
                        "next_steps": ["Next"] if n == 0 else [],
                    }
                ),
            )
        self.call("log add --event question --text backfill --date 2026-12-28 --reflow")
        report = self.restart()
        logs = report["recent_log"]
        self.assertEqual(logs["count"], 7)
        self.assertEqual(logs["omitted"], 4)
        self.assertEqual(logs["items"][0]["narrative"], "backfill")
        self.assertTrue(logs["items"][1]["narrative"].endswith("…"))
        self.assertLess(len(dump(report).encode()), 8192)
        for log in logs["items"]:
            self.call("show " + log["ref"] + " --as-of " + report["snapshot"])
        self.assertEqual(report["next_steps"]["items"][0]["action"], "Next")
        self.call("log correct LOG-000001 --reason Updated --text Withdrawn")
        self.assertEqual(self.restart()["next_steps"]["count"], 0)
        self.call("log add --event next --text Investigate")
        self.assertEqual(
            self.restart()["next_steps"]["items"][0]["action"], "Investigate"
        )
