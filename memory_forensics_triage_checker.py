#!/usr/bin/env python3
"""Memory Forensics Triage Checker.

Reads declared memory-forensics findings (JSON) for one host and scores
DFIR triage completeness against an artifact checklist, severity from the
findings themselves, and the evidence gaps that would weaken a report or
a court submission.

Dependency-free, offline, read-only: it never reads a memory image, runs
Volatility or touches a live host. All shipped samples are synthetic.
"""
import argparse
import csv
import io
import json
import sys

# artifact id -> (label, weight, why it matters / gap fix)
ARTIFACTS = {
    "memory_image_acquired": ("Memory image acquired before reboot/containment", 15,
        "Acquire RAM first; rebooting destroys injected code, keys and C2 state."),
    "image_hash_recorded": ("Image hash (SHA-256) recorded at acquisition", 8,
        "Hash at acquisition and record it in the case notes for chain of custody."),
    "chain_of_custody": ("Chain of custody documented", 7,
        "Document who handled the image, when, and where copies live."),
    "process_list_reviewed": ("Process list reviewed (pslist/psscan delta)", 10,
        "Compare pslist vs psscan; hidden processes are a rootkit signal."),
    "injected_code_checked": ("Injected/unbacked executable memory checked (malfind)", 12,
        "Run malfind-style checks for RWX unbacked regions in every process."),
    "network_connections_reviewed": ("Network connections from memory reviewed", 10,
        "Extract sockets/connections; dead C2 sockets survive only in RAM."),
    "dlls_and_handles_reviewed": ("Loaded DLLs and open handles reviewed", 8,
        "Check for DLLs loaded from temp paths and handles to LSASS."),
    "credential_access_checked": ("Credential access checked (LSASS, SAM, vaults)", 10,
        "Check LSASS access and credential dumping before resetting passwords."),
    "persistence_checked": ("Persistence in memory checked (services, tasks, callbacks)", 8,
        "Review services, scheduled tasks and kernel callbacks resident in RAM."),
    "timeline_built": ("Memory timeline correlated with disk/log timeline", 6,
        "Correlate process creation times in RAM with disk and log evidence."),
    "findings_evidence_preserved": ("Finding artifacts extracted and preserved", 6,
        "Extract and hash the memory regions behind every finding."),
}

# finding type -> (base severity 0..100, MITRE ATT&CK, recommended next step)
FINDING_TYPES = {
    "injected_code": (85, "T1055 Process Injection",
        "Extract the injected region, identify the host process and its parent."),
    "process_hollowing": (90, "T1055.012 Process Hollowing",
        "Dump the hollowed process image and compare with the on-disk binary."),
    "credential_dumping": (95, "T1003 OS Credential Dumping",
        "Assume all credentials on the host are compromised; reset from a clean host."),
    "lsass_access": (90, "T1003.001 LSASS Memory",
        "Identify the accessing process; treat domain credentials as exposed."),
    "rootkit_hook": (95, "T1014 Rootkit",
        "Do not trust the OS; rebuild from known-good media and hunt fleet-wide."),
    "kernel_callback": (85, "T1014 Rootkit",
        "Identify the registering driver; check its signature and load path."),
    "c2_beacon": (85, "T1071 Application Layer Protocol",
        "Extract C2 indicators, block egress, hunt the fleet for the same beacon."),
    "unbacked_executable_memory": (75, "T1055 Process Injection",
        "Dump the region and scan it; check for reflective loading."),
    "suspicious_dll": (65, "T1574.001 DLL Search Order Hijacking",
        "Hash the DLL, check its path and signature, hunt for the same hash."),
    "persistence_mechanism": (70, "T1547 Boot or Logon Autostart Execution",
        "Record the mechanism, remove it during eradication, verify after reboot."),
    "hidden_process": (90, "T1014 Rootkit",
        "Extract the hidden process; assume kernel-level compromise until disproven."),
    "encryption_keys_in_memory": (60, "T1005 Data from Local System",
        "Preserve keys for possible decryption; restrict access to the image."),
    "suspicious_service": (65, "T1543.003 Windows Service",
        "Capture the service binary path and account; check creation time."),
    "staged_payload": (80, "T1074 Data Staged",
        "Extract the staged payload before containment wipes it."),
}

STATUS_VALUE = {"implemented": 1.0, "partial": 0.5, "missing": 0.0}
SEVERITY_MULTIPLIER = {"low": 0.5, "medium": 0.75, "high": 1.0, "critical": 1.15}


class ValidationError(ValueError):
    pass


def validate(data):
    if not isinstance(data, dict):
        raise ValidationError("top level must be a JSON object")
    artifacts = data.get("artifacts", {})
    if not isinstance(artifacts, dict):
        raise ValidationError("'artifacts' must be an object")
    for aid, status in artifacts.items():
        if aid not in ARTIFACTS:
            raise ValidationError(f"unknown artifact id: {aid}")
        if status not in STATUS_VALUE:
            raise ValidationError(
                f"artifact '{aid}': status must be implemented, partial or missing")
    findings = data.get("findings", [])
    if not isinstance(findings, list):
        raise ValidationError("'findings' must be a list")
    seen = set()
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            raise ValidationError(f"findings[{i}] must be an object")
        fid = f.get("id")
        if not isinstance(fid, str) or not fid.strip():
            raise ValidationError(f"findings[{i}].id is required")
        if fid in seen:
            raise ValidationError(f"duplicate finding id: {fid}")
        seen.add(fid)
        if f.get("type") not in FINDING_TYPES:
            raise ValidationError(
                f"finding '{fid}': unknown type {f.get('type')!r}; "
                f"known: {', '.join(sorted(FINDING_TYPES))}")
        if f.get("severity", "high") not in SEVERITY_MULTIPLIER:
            raise ValidationError(
                f"finding '{fid}': severity must be low, medium, high or critical")
        if not isinstance(f.get("evidence_preserved", False), bool):
            raise ValidationError(f"finding '{fid}': evidence_preserved must be true/false")
    return data


def assess_finding(f):
    base, mitre, step = FINDING_TYPES[f["type"]]
    severity = f.get("severity", "high")
    score = round(min(100.0, base * SEVERITY_MULTIPLIER[severity]), 1)
    return {
        "id": f["id"], "type": f["type"], "severity": severity,
        "process": f.get("process", ""), "detail": f.get("detail", ""),
        "evidence_preserved": f.get("evidence_preserved", False),
        "severity_score": score, "mitre": mitre, "next_step": step,
    }


def analyse(data):
    validate(data)
    declared = data.get("artifacts", {})
    rows, points = [], 0.0
    for aid, (label, weight, fix) in ARTIFACTS.items():
        status = declared.get(aid, "missing")
        earned = weight * STATUS_VALUE[status]
        points += earned
        rows.append({"id": aid, "label": label, "status": status,
                     "weight": weight, "earned": earned,
                     "fix": "" if status == "implemented" else fix})
    completeness = round(points, 1)  # weights sum to 100
    findings = sorted((assess_finding(f) for f in data.get("findings", [])),
                      key=lambda f: (-f["severity_score"], f["id"]))
    if findings:
        top = findings[0]["severity_score"]
        rest = sum(f["severity_score"] for f in findings[1:])
        # Worst finding dominates; each extra finding adds diminishing weight.
        severity_score = round(min(100.0, top + rest * 0.08), 1)
    else:
        severity_score = 0.0
    gaps = [r for r in rows if r["status"] != "implemented"]
    unpreserved = [f for f in findings if not f["evidence_preserved"]]
    # Triage score: completeness is the work product; severe findings with
    # incomplete triage are penalised because the host is dangerous AND
    # under-examined. A clean, complete triage scores 100.
    penalty = round(severity_score * (100 - completeness) / 100 * 0.3, 1)
    triage = round(max(0.0, completeness - penalty), 1)
    return {
        "case_id": data.get("case_id", "Unnamed case"),
        "host": data.get("host", "unknown host"),
        "triage_score": triage,
        "grade": ("A" if triage >= 90 else "B" if triage >= 75
                  else "C" if triage >= 60 else "D" if triage >= 40 else "F"),
        "verdict": ("THOROUGH" if triage >= 85 else "ADEQUATE" if triage >= 65
                    else "GAPS" if triage >= 40 else "CRITICAL"),
        "completeness_score": completeness,
        "severity_score": severity_score,
        "severity_band": ("CRITICAL" if severity_score >= 85 else
                          "HIGH" if severity_score >= 65 else
                          "MEDIUM" if severity_score >= 40 else
                          "LOW" if severity_score > 0 else "NONE"),
        "finding_count": len(findings),
        "evidence_gap_count": len(gaps) + len(unpreserved),
        "artifacts": rows, "evidence_gaps": gaps,
        "unpreserved_findings": [f["id"] for f in unpreserved],
        "findings": findings,
        "mitre_techniques": sorted({f["mitre"] for f in findings}),
    }


def render_text(r):
    lines = [
        f"Memory Forensics Triage: {r['case_id']} ({r['host']})",
        f"Triage score  : {r['triage_score']}/100  Grade {r['grade']}  "
        f"Verdict {r['verdict']}",
        f"Completeness  : {r['completeness_score']}/100",
        f"Severity      : {r['severity_score']}/100 ({r['severity_band']}, "
        f"{r['finding_count']} findings)",
        f"Evidence gaps : {r['evidence_gap_count']}",
        "", "Findings by severity (highest first):",
    ]
    if not r["findings"]:
        lines.append("  none declared")
    for f in r["findings"]:
        kept = "evidence preserved" if f["evidence_preserved"] else "EVIDENCE NOT PRESERVED"
        lines.append(f"  [{f['severity_score']}] {f['id']} {f['type']} "
                     f"({f['severity']}) in {f['process'] or 'unknown process'} - {kept}")
        lines.append(f"       MITRE: {f['mitre']}")
        lines.append(f"       Next : {f['next_step']}")
    lines += ["", "Artifact checklist:"]
    for a in r["artifacts"]:
        lines.append(f"  {a['status']:<11} {a['label']} ({a['earned']}/{a['weight']})")
        if a["fix"]:
            lines.append(f"              Gap fix: {a['fix']}")
    if r["unpreserved_findings"]:
        lines += ["", "Findings without preserved evidence: "
                  + ", ".join(r["unpreserved_findings"])]
    return "\n".join(lines) + "\n"


def render_csv(r):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["kind", "id", "label_or_type", "status_or_severity",
                "score_or_weight", "mitre", "fix_or_next_step"])
    for a in r["artifacts"]:
        w.writerow(["artifact", a["id"], a["label"], a["status"],
                    a["earned"], "", a["fix"]])
    for f in r["findings"]:
        w.writerow(["finding", f["id"], f["type"], f["severity"],
                    f["severity_score"], f["mitre"], f["next_step"]])
    return buf.getvalue()


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Score memory-forensics triage completeness, severity "
                    "and evidence gaps from declared findings JSON.")
    p.add_argument("input", help="path to findings JSON")
    p.add_argument("--format", choices=("text", "json", "csv"), default="text")
    p.add_argument("--output", help="write report to this file instead of stdout")
    p.add_argument("--fail-below", type=float, default=None,
                   help="exit 1 if triage score is below this value")
    args = p.parse_args(argv)
    try:
        with open(args.input, encoding="utf-8") as fh:
            data = json.load(fh)
        result = analyse(data)
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = (json.dumps(result, indent=2) + "\n" if args.format == "json"
           else render_csv(result) if args.format == "csv"
           else render_text(result))
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(out)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(out)
    if args.fail_below is not None and result["triage_score"] < args.fail_below:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
