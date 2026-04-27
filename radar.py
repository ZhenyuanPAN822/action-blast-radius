from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable


WORKFLOW_GLOBS = ("*.yml", "*.yaml")
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
USES_RE = re.compile(r"\buses:\s*['\"]?([^'\"\s#]+)")
SECRET_RE = re.compile(r"\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}")
PERMISSION_LINE_RE = re.compile(r"^\s*([A-Za-z-]+):\s*(read|write|none)\s*(?:#.*)?$", re.MULTILINE)


@dataclass
class Finding:
    workflow: str
    severity: str
    category: str
    title: str
    evidence: str
    impact: str
    fix: str


def find_workflow_files(target: Path) -> list[Path]:
    target = target.resolve()
    if target.is_file():
        return [target] if target.suffix.lower() in {".yml", ".yaml"} else []
    workflow_dir = target / ".github" / "workflows"
    search_root = workflow_dir if workflow_dir.exists() else target
    files: list[Path] = []
    for pattern in WORKFLOW_GLOBS:
        files.extend(search_root.glob(pattern))
    return sorted(p for p in files if p.is_file())


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def extract_events(text: str) -> set[str]:
    events: set[str] = set()
    known = {
        "pull_request_target",
        "pull_request",
        "push",
        "workflow_run",
        "workflow_dispatch",
        "schedule",
        "issue_comment",
        "repository_dispatch",
    }
    lines = text.splitlines()
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("on:"):
            inline = stripped[3:].strip()
            if inline:
                for event in known:
                    if event in inline:
                        events.add(event)
            base_indent = len(line) - len(line.lstrip())
            for child in lines[i + 1 : i + 20]:
                if not child.strip() or child.lstrip().startswith("#"):
                    continue
                indent = len(child) - len(child.lstrip())
                if indent <= base_indent:
                    break
                token = child.strip().split(":", 1)[0].lstrip("- ").strip()
                if token in known:
                    events.add(token)
    for event in known:
        if re.search(rf"\b{re.escape(event)}\b", text):
            events.add(event)
    return events


def extract_permissions(text: str) -> dict[str, str]:
    permissions: dict[str, str] = {}
    if re.search(r"^\s*permissions:\s*write-all\s*$", text, re.MULTILINE):
        permissions["*"] = "write-all"
    if re.search(r"^\s*permissions:\s*read-all\s*$", text, re.MULTILINE):
        permissions["*"] = "read-all"
    for match in PERMISSION_LINE_RE.finditer(text):
        permissions[match.group(1)] = match.group(2)
    return permissions


def extract_actions(text: str) -> list[str]:
    return USES_RE.findall(text)


def is_third_party_action(action: str) -> bool:
    repo = action.split("@", 1)[0].lower()
    return not (
        repo.startswith("actions/")
        or repo.startswith("./")
        or repo.startswith("github/")
        or repo.startswith("docker://")
    )


def action_ref(action: str) -> str:
    return action.rsplit("@", 1)[1] if "@" in action else ""


def checkout_persists_credentials(text: str) -> bool:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if "uses:" in line and "actions/checkout" in line:
            block = "\n".join(lines[i : i + 12])
            if re.search(r"persist-credentials:\s*false", block):
                return False
            return True
    return False


def analyze_workflow(path: Path, root: Path) -> tuple[dict, list[Finding]]:
    text = read_text(path)
    try:
        rel = str(path.relative_to(root))
    except ValueError:
        rel = path.name
    events = extract_events(text)
    permissions = extract_permissions(text)
    actions = extract_actions(text)
    secrets = sorted(set(SECRET_RE.findall(text)))
    findings: list[Finding] = []

    def add(severity: str, category: str, title: str, evidence: str, impact: str, fix: str) -> None:
        findings.append(Finding(rel, severity, category, title, evidence, impact, fix))

    if "pull_request_target" in events:
        add(
            "critical",
            "trigger",
            "pull_request_target can expose trusted context to untrusted changes",
            "Workflow includes pull_request_target.",
            "A malicious pull request can reach workflows that have elevated token permissions or secrets.",
            "Prefer pull_request for untrusted code; if pull_request_target is required, avoid checking out fork code and restrict permissions.",
        )
    if "workflow_run" in events:
        add(
            "high",
            "trigger",
            "workflow_run creates a chained trust boundary",
            "Workflow includes workflow_run.",
            "A compromised upstream workflow can influence a privileged downstream workflow.",
            "Validate artifacts, restrict permissions, and separate untrusted build jobs from trusted deploy jobs.",
        )
    if permissions.get("*") == "write-all":
        add(
            "critical",
            "permissions",
            "Workflow grants write-all permissions",
            "permissions: write-all",
            "Any compromised step or action receives broad repository write capability.",
            "Replace write-all with explicit least-privilege permissions at workflow or job level.",
        )
    for scope, value in permissions.items():
        if value == "write" and scope in {"contents", "pull-requests", "actions", "packages", "id-token"}:
            add(
                "high",
                "permissions",
                f"{scope}: write increases blast radius",
                f"{scope}: write",
                "Compromised workflow code can mutate repository resources or deployment identity.",
                f"Set {scope}: read or none unless this job demonstrably needs write access.",
            )
    for action in actions:
        ref = action_ref(action)
        if ref and not SHA_RE.match(ref):
            add(
                "medium",
                "supply-chain",
                "Action is not pinned to an immutable commit SHA",
                action,
                "Tags and branches can move, so a compromised action release can affect future runs.",
                "Pin third-party and sensitive actions to a full commit SHA; record the human-readable version in a comment.",
            )
        if is_third_party_action(action) and any(v in {"write", "write-all"} for v in permissions.values()):
            add(
                "high",
                "supply-chain",
                "Third-party action runs with write-capable token",
                action,
                "A compromised third-party action could use the workflow token to alter repository state.",
                "Reduce permissions, pin the action, or isolate it in a read-only job.",
            )
    if checkout_persists_credentials(text):
        add(
            "medium",
            "credentials",
            "actions/checkout may persist credentials",
            "actions/checkout found without persist-credentials: false.",
            "Later shell commands may inherit a token-bearing git remote configuration.",
            "Set persist-credentials: false unless subsequent git push operations are required.",
        )
    if secrets and ("pull_request_target" in events or any(v in {"write", "write-all"} for v in permissions.values())):
        add(
            "critical",
            "secrets",
            "Secrets are referenced in a privileged or risky workflow",
            ", ".join(secrets),
            "Secret-bearing steps combined with elevated triggers or write permissions raise exfiltration impact.",
            "Move secret use to trusted deployment workflows and gate execution on protected branches/environments.",
        )

    workflow = {
        "file": rel,
        "events": sorted(events),
        "permissions": permissions,
        "actions": actions,
        "secrets_referenced": secrets,
    }
    return workflow, findings


def severity_score(severity: str) -> int:
    return {"critical": 25, "high": 15, "medium": 8, "low": 3}.get(severity, 1)


def analyze_target(target: str) -> dict:
    root = Path(target).resolve()
    files = find_workflow_files(root)
    workflows: list[dict] = []
    findings: list[Finding] = []
    for path in files:
        workflow, workflow_findings = analyze_workflow(path, root if root.is_dir() else path.parent)
        workflows.append(workflow)
        findings.extend(workflow_findings)

    raw_score = sum(severity_score(f.severity) for f in findings)
    risk_score = min(100, raw_score)
    if risk_score >= 70:
        classification = "HIGH_BLAST_RADIUS"
    elif risk_score >= 35:
        classification = "REVIEW_BEFORE_MERGE"
    elif risk_score > 0:
        classification = "LOW_TO_MODERATE_RISK"
    else:
        classification = "NO_OBVIOUS_RISK"

    severity_counts: dict[str, int] = {}
    for finding in findings:
        severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1

    return {
        "target": str(root),
        "workflow_count": len(workflows),
        "finding_count": len(findings),
        "risk_score": risk_score,
        "classification": classification,
        "severity_counts": severity_counts,
        "workflows": workflows,
        "findings": [asdict(f) for f in findings],
    }


def to_markdown(report: dict) -> str:
    lines = [
        "# GitHub Actions Blast Radius Report",
        "",
        f"- Target: `{report['target']}`",
        f"- Workflows scanned: {report['workflow_count']}",
        f"- Findings: {report['finding_count']}",
        f"- Risk score: {report['risk_score']}/100",
        f"- Classification: {report['classification']}",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No obvious workflow blast-radius issues were detected by the current rule set.")
    for item in report["findings"]:
        lines.extend(
            [
                f"### [{item['severity'].upper()}] {item['title']}",
                "",
                f"- Workflow: `{item['workflow']}`",
                f"- Category: {item['category']}",
                f"- Evidence: {item['evidence']}",
                f"- Impact: {item['impact']}",
                f"- Fix: {item['fix']}",
                "",
            ]
        )
    lines.extend(["## Workflow Inventory", ""])
    for workflow in report["workflows"]:
        lines.extend(
            [
                f"### `{workflow['file']}`",
                "",
                f"- Events: {', '.join(workflow['events']) or 'not detected'}",
                f"- Permissions: `{json.dumps(workflow['permissions'], ensure_ascii=False)}`",
                f"- Actions: {', '.join(workflow['actions']) or 'none detected'}",
                f"- Secrets referenced: {', '.join(workflow['secrets_referenced']) or 'none detected'}",
                "",
            ]
        )
    return "\n".join(lines)


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Map GitHub Actions workflow blast-radius risk.")
    parser.add_argument("target", help="Repo root, .github/workflows directory, or one workflow YAML file.")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of Markdown.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    report = analyze_target(args.target)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(to_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
