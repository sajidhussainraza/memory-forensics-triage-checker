<p align="center">
  <img src="assets/banner.svg" alt="Memory Forensics Triage Checker banner" width="1280">
</p>

<h1 align="center">Memory Forensics Triage Checker</h1>

<p align="center"><strong>Score DFIR triage completeness and severity. Surface every evidence gap before the report.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

**Problem:** memory evidence is the first thing lost and the last thing checked. A host gets rebooted during containment, LSASS access is never looked for, the injected region behind the headline finding was never extracted, and the report discovers the gaps weeks later.

**Solution:** declare the eleven triage artifacts (image acquired, hash recorded, malfind-style checks, LSASS review, timeline, preserved evidence) as implemented, partial or missing, plus each finding with type, severity and whether its evidence was preserved. The tool scores completeness, finding severity with MITRE mapping, and a triage score that penalises severe findings on an under-examined host, then lists every evidence gap with its fix.

**Result:** one number for the case file, one gap list for the analyst, and no silent "we forgot to check LSASS".

Project #57 in a daily open-source security tooling series by
Sajid Hussain Raza (Cyber Legends, Lahore), alongside ransomware and
AI-agent defense tools such as the multi-layer ransomware defense
analyzer and the multi-agent ransomware propagation tracer.

> Only assess systems and data you own or have permission to assess.
> This tool only reads a JSON file: it has no network code, executes
> nothing and modifies nothing. All shipped samples are synthetic.

Scoring model: [docs/scoring.md](docs/scoring.md).
Workshop walkthrough: [docs/lab-guide.md](docs/lab-guide.md).
Background: [docs/triage-order.md](docs/triage-order.md).

## Quick start

```bash
python3 memory_forensics_triage_checker.py examples/sample-critical.json
python3 memory_forensics_triage_checker.py examples/sample-watch.json --format json
python3 memory_forensics_triage_checker.py examples/sample-thorough.json --format csv
python3 memory_forensics_triage_checker.py examples/sample-thorough.json --fail-below 60
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file
or validation errors. Use `--output report.txt` to write to a file.

Sample verdicts: `sample-critical.json` scores 0/F/CRITICAL (severity 100, 15 evidence gaps), `sample-watch.json` scores 74.0/C/ADEQUATE, and `sample-thorough.json` scores 100/A/THOROUGH. Generated text, JSON and CSV
outputs for all three samples live in `examples/`.

## Input format

```json
{
  "case_id": "CASE-SYN-002",
  "host": "srv-app-03 (synthetic)",
  "artifacts": {"memory_image_acquired": "implemented",
                "injected_code_checked": "implemented",
                "credential_access_checked": "partial"},
  "findings": [
    {"id": "F1", "type": "unbacked_executable_memory", "severity": "high",
     "process": "app-server.exe", "evidence_preserved": true}
  ]
}
```

Finding types cover injected code, process hollowing, credential dumping, LSASS access, rootkit hooks, hidden processes, C2 beacons and more; each maps to a MITRE ATT&CK technique and a next step. Omitted artifacts count as `missing`. Unknown artifact ids, finding types and severities are rejected. This tool scores declared triage work; it does not read a memory image or replace Volatility analysis.

## Tests

```bash
python3 -m unittest discover -s tests
```

21 tests, standard library only.

## Author

Sajid Hussain Raza, cybersecurity lecturer, AI security engineer and red
teamer, Director and Co-Founder of Cyber Legends, Lahore, Pakistan.
Part of a daily open-source security tooling series on AI-agent and
ransomware defense.

## License

MIT. See [LICENSE](LICENSE).
