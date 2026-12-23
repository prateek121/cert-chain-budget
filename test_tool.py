import base64
import json
from pathlib import Path
import subprocess
import sys
import unittest

from tool import BEGIN, END, measure, pem_certificates


ROOT = Path(__file__).parent
BUNDLE = ROOT / "examples" / "demo-chain.pem"


class CertificateBudgetTests(unittest.TestCase):
    def run_cli(self, budget, *options, bundle=BUNDLE):
        return subprocess.run([sys.executable, str(ROOT / "tool.py"), str(bundle),
                               "--budget", str(budget), "--json", *options], capture_output=True)

    def test_renewal_candidate(self):
        candidate = BUNDLE.with_name("demo-ml-dsa-chain.pem")
        run = self.run_cli(8192, "--name", "payroll-proxy", "--baseline", str(BUNDLE),
                           bundle=candidate)
        self.assertEqual(run.returncode, 1, run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual(report["name"], "payroll-proxy")
        self.assertEqual(report["total_der_bytes"], 11013)
        self.assertEqual(report["baseline_der_bytes"], 1381)
        self.assertEqual(report["change_bytes"], 9632)
        self.assertEqual(report["remaining_bytes"], -2821)
        self.assertFalse(report["within_budget"])

    def test_budget_applies_to_candidate_only(self):
        run = self.run_cli(1381, "--baseline", str(BUNDLE.with_name("demo-ml-dsa-chain.pem")))
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(json.loads(run.stdout)["change_bytes"], -9632)
        self.assertNotIn("name", json.loads(run.stdout))

    def test_bad_comparison_does_not_emit_a_partial_report(self):
        for options in (("--baseline", str(ROOT / "missing.pem")), ("--name", " "), ("--name", " asset")):
            with self.subTest(options=options):
                run = self.run_cli(8192, *options)
                self.assertEqual(run.returncode, 2)
                self.assertFalse(run.stdout)

    def test_exact_budget_and_overage(self):
        certs = list(pem_certificates(BUNDLE.read_bytes()))
        lengths = [len(c) for c in certs]
        self.assertEqual(len(lengths), 2)
        for budget, code in ((sum(lengths), 0), (sum(lengths) - 1, 1)):
            run = self.run_cli(budget)
            self.assertEqual(run.returncode, code, run.stderr)
            report = json.loads(run.stdout)
            self.assertEqual([row["der_bytes"] for row in report["certificates"]], lengths)
            self.assertEqual(report["remaining_bytes"], budget - sum(lengths))

    def test_repeated_certificates_count(self):
        data = BUNDLE.read_bytes().replace(b"\n", b"\r\n")
        one = measure(data, 0, "openssl")
        two = measure(data + data, 0, "openssl")
        self.assertEqual(two["total_der_bytes"], one["total_der_bytes"] * 2)

    def test_malformed_input(self):
        der = next(pem_certificates(BUNDLE.read_bytes()))
        for payload in (b"", b"junk", BEGIN, BEGIN + b"\n!!!\n" + END,
                        BEGIN + b"\nYQ==\n" + END, BUNDLE.read_bytes() + b"trailing junk",
                        BEGIN + b"\n" + base64.b64encode(der + b"extra") + b"\n" + END):
            with self.subTest(size=len(payload)), self.assertRaises(ValueError):
                measure(payload, 1, "openssl")

    def test_negative_budget_is_input_error(self):
        run = self.run_cli(-1)
        self.assertEqual(run.returncode, 2)
        self.assertFalse(run.stdout)
