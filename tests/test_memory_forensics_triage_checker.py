import json, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import memory_forensics_triage_checker as tool

ROOT = Path(__file__).resolve().parent.parent
def finding(fid="F1", ftype="injected_code", severity="high", kept=True):
    return {"id": fid, "type": ftype, "severity": severity,
            "process": "p.exe", "evidence_preserved": kept}

class TestMemoryTriage(unittest.TestCase):
    def test_critical_sample(self):
        r = tool.analyse(json.loads((ROOT/"examples/sample-critical.json").read_text()))
        self.assertEqual(r["verdict"], "CRITICAL"); self.assertEqual(r["grade"], "F")
        self.assertEqual(r["severity_band"], "CRITICAL")
        self.assertEqual(len(r["unpreserved_findings"]), 4)
    def test_watch_sample(self):
        r = tool.analyse(json.loads((ROOT/"examples/sample-watch.json").read_text()))
        self.assertEqual(r["verdict"], "ADEQUATE")
        self.assertTrue(65 <= r["triage_score"] < 85)
    def test_thorough_sample(self):
        r = tool.analyse(json.loads((ROOT/"examples/sample-thorough.json").read_text()))
        self.assertEqual(r["triage_score"], 100.0); self.assertEqual(r["grade"], "A")
        self.assertEqual(r["evidence_gap_count"], 0)
    def test_weights_sum_100(self):
        self.assertEqual(sum(w for _, w, _ in tool.ARTIFACTS.values()), 100)
    def test_omitted_artifacts_missing(self):
        r = tool.analyse({"findings": []})
        self.assertEqual(r["completeness_score"], 0)
        self.assertEqual(len(r["evidence_gaps"]), len(tool.ARTIFACTS))
    def test_partial_half_credit(self):
        r = tool.analyse({"artifacts": {"memory_image_acquired": "partial"}})
        self.assertEqual(r["completeness_score"], 7.5)
    def test_no_findings_no_severity(self):
        r = tool.analyse({"artifacts": {k: "implemented" for k in tool.ARTIFACTS}})
        self.assertEqual(r["severity_score"], 0.0); self.assertEqual(r["severity_band"], "NONE")
    def test_severity_ordering(self):
        r = tool.analyse({"findings": [finding("F1", "suspicious_dll", "low"),
                                       finding("F2", "credential_dumping", "critical")]})
        self.assertEqual(r["findings"][0]["id"], "F2")
    def test_severity_multiplier(self):
        low = tool.assess_finding(finding(severity="low"))["severity_score"]
        high = tool.assess_finding(finding(severity="high"))["severity_score"]
        self.assertLess(low, high)
    def test_severity_capped_100(self):
        r = tool.analyse({"findings": [finding(f"F{i}", "rootkit_hook", "critical")
                                       for i in range(5)]})
        self.assertLessEqual(r["severity_score"], 100.0)
    def test_incomplete_severe_penalised(self):
        severe = [finding(ftype="credential_dumping", severity="critical")]
        full = tool.analyse({"artifacts": {k: "implemented" for k in tool.ARTIFACTS},
                             "findings": severe})
        empty = tool.analyse({"findings": severe})
        self.assertEqual(full["triage_score"], 100.0)
        self.assertEqual(empty["triage_score"], 0.0)
    def test_unknown_artifact_rejected(self):
        with self.assertRaises(tool.ValidationError):
            tool.analyse({"artifacts": {"nope": "implemented"}})
    def test_unknown_finding_type_rejected(self):
        with self.assertRaises(tool.ValidationError):
            tool.analyse({"findings": [finding(ftype="alien_code")]})
    def test_bad_severity_rejected(self):
        with self.assertRaises(tool.ValidationError):
            tool.analyse({"findings": [finding(severity="spicy")]})
    def test_duplicate_finding_rejected(self):
        with self.assertRaises(tool.ValidationError):
            tool.analyse({"findings": [finding(), finding()]})
    def test_mitre_mapped(self):
        r = tool.analyse({"findings": [finding(ftype="lsass_access")]})
        self.assertTrue(any("T1003.001" in t for t in r["mitre_techniques"]))
    def test_gap_count_includes_unpreserved(self):
        r = tool.analyse({"artifacts": {k: "implemented" for k in tool.ARTIFACTS},
                          "findings": [finding(kept=False)]})
        self.assertEqual(r["evidence_gap_count"], 1)
    def test_csv_rows(self):
        out = tool.render_csv(tool.analyse({"findings": [finding()]}))
        self.assertIn("artifact,memory_image_acquired", out)
        self.assertIn("finding,F1,injected_code", out)
    def test_cli_json_fail_below(self):
        p = subprocess.run([sys.executable, str(ROOT/"memory_forensics_triage_checker.py"),
                            str(ROOT/"examples/sample-critical.json"),
                            "--format", "json", "--fail-below", "60"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(json.loads(p.stdout)["verdict"], "CRITICAL")
    def test_cli_bad_file_exit_2(self):
        p = subprocess.run([sys.executable, str(ROOT/"memory_forensics_triage_checker.py"),
                            "nope.json"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
    def test_cli_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)/"r.txt"
            p = subprocess.run([sys.executable, str(ROOT/"memory_forensics_triage_checker.py"),
                                str(ROOT/"examples/sample-thorough.json"),
                                "--output", str(out), "--fail-below", "60"],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0); self.assertIn("THOROUGH", out.read_text())

if __name__ == "__main__":
    unittest.main()
