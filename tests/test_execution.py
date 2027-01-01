import shutil
import tomllib
import unittest
from pathlib import Path

from demo import Scratch, dump

from notebook_cli.contract import digest


class Execution(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(Scratch())
        self.call = self.t.call

    def approve(self, target, cmd):
        scope = self.call(cmd + " --dry-run")["result"]["scope"]
        self.t.operator(scope)
        return self.call(
            "approve " + target + " --reason Reviewed --input -", stdin=dump(scope)
        )["result"]["id"]

    def setup_run(self, name="verifier", code=0):
        self.call("init --root research --name Test --timezone UTC")
        self.call("source create --input fixtures/source.toml")
        self.call("direction create --input fixtures/direction.toml")
        self.call("experiment create --input fixtures/experiment.toml")
        self.call("experiment freeze EXP-000001 --expect-revision 1")
        tool = tomllib.loads(Path("fixtures/verifier.toml").read_text())
        tool.update(
            executable="builtin:" + name,
            executable_sha256=digest(("builtin:" + name).encode()),
            acceptable_exit_codes=[code],
        )
        self.call("tool register --slug verifier --input -", stdin=dump(tool))
        cmd = "run enqueue EXP-000001 --tool TOOL-verifier"
        apr = self.approve("TOOL-verifier", cmd)
        self.call(cmd + " --approval " + apr)
        return apr

    def test_failure(self):
        self.setup_run("failure")
        self.call("researchd --root research --once", 8)
        self.assertEqual(
            self.call("job wait JOB-000001 --timeout-seconds 0", 8)["errors"][0][
                "code"
            ],
            "JOB_FAILED",
        )
        self.assertEqual(
            self.call("show RUN-000001")["result"]["record"]["status"], "failed"
        )

    def test_nonzero_and_replay(self):
        self.setup_run("nonzero", 3)
        self.call("researchd --root research --once")
        self.assertEqual(
            self.call("run show RUN-000001")["result"]["record"]["exit_code"], 3
        )
        cmd = "run replay RUN-000001"
        self.call(cmd, 6)
        apr = self.approve("TOOL-verifier", cmd)
        self.call(cmd + " --approval " + apr)
        self.call("researchd --root research --once")
        self.assertEqual(
            self.call("show RUN-000002")["result"]["record"]["replay_of"],
            "RUN-000001@3",
        )

    def test_clone(self):
        self.setup_run()
        shutil.copytree("research", "clone")
        self.call("researchd --root clone --once")
        self.assertEqual(
            self.call("job show JOB-000001 --root clone")["result"]["record"]["status"],
            "blocked",
        )

    def test_revocation(self):
        apr = self.setup_run()
        self.call("revoke " + apr + " --reason Withdrawn")
        self.assertEqual(
            self.call("researchd --root research --once")["result"]["processed"], 0
        )
        self.assertEqual(
            self.call("job show JOB-000001")["result"]["record"]["status"], "cancelled"
        )

    def test_disagreement(self):
        self.t.walkthrough()
        body = self.call("show FND-000001 --body-only")
        body["reproduction"]["expected"][0]["value"] = 7
        body["claim"] = "There are seven rows."
        self.call("edit FND-000001 --expect-revision 1 --input -", stdin=dump(body))
        cmd = "finding reproduce FND-000001"
        self.call(cmd, 6)
        apr = self.approve("FND-000001", cmd)
        job = self.call(cmd + " --approval " + apr)["result"]
        self.call("researchd --root research --once")
        self.call("job wait " + job["job_id"] + " --timeout-seconds 0")
        result = self.call("finding replication " + job["replication_id"])["result"][
            "record"
        ]
        self.assertEqual(result["verdict"], "disagreed")
        self.assertEqual(result["execution_status"], "succeeded")
        self.assertEqual(
            self.call("show REP-000001")["result"]["record"]["verdict"], "matched"
        )

    def test_review(self):
        self.t.walkthrough()
        self.t.operator()
        r = {
            "finding": "FND-000001@1",
            "disposition": "accept",
            "requested_classification": "candidate-novel",
            "rationale": "Further search required",
            "evidence": ["RUN-000001@3"],
            "limitations": [],
        }
        self.call(
            "finding review FND-000001 --input - --reason Reviewed --expect-revision 1",
            stdin=dump(r),
        )
        self.call(
            "finding classify FND-000001 candidate-novel --decision DEC-000001 --reason Reviewed --expect-revision 1"
        )
        self.assertEqual(
            self.call("show FND-000001@1")["result"]["record"]["classification"],
            "unresolved",
        )
        self.assertTrue(self.call("backlinks FND-000001")["items"])
        self.assertTrue(
            (
                self.t.root
                / "findings/novel/fnd-000001-fixture-cardinality.toml".replace(
                    "fnd-", "FND-"
                )
            ).is_file()
        )

    def test_external(self):
        self.t.walkthrough()
        self.t.operator()
        report = self.call("template external-report --body-only")
        report.update(
            method="independent-implementation",
            observations=[
                {
                    "metric": "row_count",
                    "value": 4,
                    "unit": "rows",
                    "locator": "Table 1",
                }
            ],
        )
        for n in (2, 3):
            i = self.call(
                "finding record-replication FND-000001@1 --input -", stdin=dump(report)
            )["result"]["id"]
            review = {
                "replication_ref": i + "@1",
                "independence": "independent",
                "independence_group": "shared-fixture",
                "disposition": "accept",
                "rationale": "Reviewed independent observation",
                "evidence": ["RUN-000001@3"],
                "limitations": [],
            }
            self.call(
                "finding review-replication " + i + " --input - --reason Reviewed",
                stdin=dump(review),
            )
        self.assertEqual(
            self.call("show FND-000001")["result"]["independent_replications"], 1
        )

    def test_scheduled_claim(self):
        import datetime as dt

        self.t.walkthrough()
        self.approve("FND-000001", "finding reproduce FND-000001@1")
        p = self.call("show PROJECT --body-only")
        p["daemon_enabled"] = True
        self.call("edit PROJECT --expect-revision 2 --input -", stdin=dump(p))
        pd = self.call("finding reproduce FND-000001@1 --dry-run")["result"][
            "plan_digest"
        ]
        rule = self.call("template automation --body-only")
        rule.update(
            target="FND-000001@1",
            action="reproduce-finding",
            inputs={"plan_digest": pd},
            trigger={"kind": "interval", "seconds": 60, "anchor": self.t.now},
        )
        self.call("automation create --input -", stdin=dump(rule))
        self.call("automation enable AUT-000001 --expect-revision 1 --reason Approved")
        self.t.now += dt.timedelta(seconds=60)
        for count in (1, 0):
            self.assertEqual(
                self.call("researchd --root research --once")["result"]["processed"],
                count,
            )
        rep = self.call("show REP-000002")["result"]["record"]
        self.assertEqual((rep["origin"], rep["verdict"]), ("automation", "matched"))

    def test_window_means(self):
        """Use generated counts to exercise the adapter, without asserting archival provenance."""
        from notebook_cli.contract import SPEC

        self.call("init --root research --name Windows --timezone UTC")
        self.call("source create --input fixtures/source.toml")
        self.call("direction create --input fixtures/direction.toml")
        rows = ["condition,replicate,ending8000"]
        for group, n, total in (("fixation", 72, 11860), ("templating", 97, 707)):
            rows.extend(
                f"{group},{i},{total // n + int(i < total % n)}" for i in range(n)
            )
        Path("synthetic.csv").write_text("\n".join(rows) + "\n")
        bundle = tomllib.loads(Path("fixtures/experiment.toml").read_text())
        bundle["artifacts"] = {
            "items": [
                {
                    "role": "input",
                    "path": "synthetic.csv",
                    "description": "Synthetic rows for software tests",
                    "access": "local",
                }
            ]
        }
        self.call("experiment create --input -", stdin=dump(bundle))
        tool = tomllib.loads(Path("fixtures/verifier.toml").read_text())
        tool.update(
            executable="builtin:window-means",
            executable_sha256=digest(b"builtin:window-means"),
        )
        self.call("tool register --slug window-means --input -", stdin=dump(tool))
        body = tomllib.loads(Path("fixtures/finding.toml").read_text())
        body.update(
            claim="First synthetic mean exceeds the second.",
            reproduction=tomllib.loads(SPEC["examples"][2]["body"])["reproduction"],
        )
        p = body["reproduction"]
        p.update(
            experiments=["EXP-000001@1"],
            source_runs=[],
            required_artifacts=["AST-000001@1"],
            scope="Check synthetic ordering",
        )
        p["steps"][0]["inputs"] = p["required_artifacts"]
        body["evidence"][0].update(
            key="window",
            runs=[],
            experiment="EXP-000001@1",
            artifacts=p["required_artifacts"],
            locator="synthetic.csv",
            observation="Generated counts",
        )
        self.call("finding create --input -", stdin=dump(body))
        cmd = "finding reproduce FND-000001"
        apr = self.approve("FND-000001", cmd)
        self.call(cmd + " --approval " + apr)
        self.call("researchd --root research --once")
        r = self.call("show REP-000001")["result"]["record"]
        self.assertEqual(r["verdict"], "matched")
        self.assertEqual([x["outcome"] for x in r["comparisons"]], ["pass"] * 3)
        self.assertAlmostEqual(
            r["observations"]["fixation_mean"]["value"], 164.72222222222223, delta=1e-10
        )
        self.assertAlmostEqual(
            r["observations"]["templating_mean"]["value"],
            7.288659793814433,
            delta=1e-10,
        )
        Path("synthetic.csv").write_text("changed")
        self.call(cmd + " --dry-run", 4)
