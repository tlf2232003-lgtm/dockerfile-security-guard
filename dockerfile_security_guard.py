#!/usr/bin/env python3
"""dockerfile-security-guard: 100% offline Dockerfile & Docker Compose Security and Image-Bloat Auditor.

Zero external runtime dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

__version__ = "1.0.0"

SEVERITY_ORDER = {"critical": 3, "high": 2, "warn": 1}

SECRET_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:password|passwd|pwd|secret|api_?key|private_?key|access_?key|auth_?token|bearer_?token|client_?secret|db_?pass(?:word)?|postgres_?password|mysql_?root_?password|mysql_?password|redis_?password|jwt_?secret|signing_?key|aws_?secret_?access_?key|github_?token|gitlab_?token|stripe_?secret|slack_?token)(?:$|_)"
)

PLACEHOLDER_VALS = {
    "", "changeme", "change_me", "example", "placeholder",
    "your_secret_here", "your_password_here", "dummy", "none", "null", "false", "true",
}

HEAVY_BASES = {
    "python", "node", "ubuntu", "debian", "golang", "ruby",
    "openjdk", "php", "rust", "perl", "fedora", "centos", "amazonlinux",
}

DANGEROUS_CAPS = {
    "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE",
    "SYS_MODULE", "DAC_OVERRIDE", "DAC_READ_SEARCH", "NET_RAW",
}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule_id: str
    severity: str
    category: str
    title: str
    snippet: str
    fix_hint: str


@dataclass(frozen=True)
class FileReport:
    file: str
    file_type: str
    score: int
    grade: str
    critical: int
    high: int
    warn: int
    findings: List[Finding]


def compute_grade(findings: Sequence[Finding]) -> Tuple[int, str]:
    crit = sum(1 for f in findings if f.severity == "critical")
    high = sum(1 for f in findings if f.severity == "high")
    warn = sum(1 for f in findings if f.severity == "warn")
    score = max(0, 100 - crit * 25 - high * 12 - warn * 4)
    if crit >= 2:
        grade = "F"
    elif score >= 90 and crit == 0:
        grade = "A"
    elif score >= 78 and crit == 0:
        grade = "B"
    elif score >= 62:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _is_env_substitution(val: str) -> bool:
    v = val.strip().strip("'\"")
    if not v or v.lower() in PLACEHOLDER_VALS:
        return True
    if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*(?::[-+?][^}]*)?\}?", v):
        return True
    return False


def _merge_dockerfile_continuations(text: str) -> List[Tuple[int, str]]:
    raw_lines = text.splitlines()
    logical: List[Tuple[int, str]] = []
    i = 0
    n = len(raw_lines)
    while i < n:
        stripped = raw_lines[i].strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start_line = i + 1
        buf = [stripped]
        while buf[-1].endswith("\\") and i + 1 < n:
            buf[-1] = buf[-1][:-1].rstrip()
            i += 1
            nxt = raw_lines[i].strip()
            if nxt.startswith("#"):
                continue
            buf.append(nxt)
        logical.append((start_line, " ".join(part for part in buf if part)))
        i += 1
    return logical


def _parse_kv_pairs(rest: str) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    eq_matches = list(re.finditer(r'([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\'[^\']*\'|\S*)', rest))
    if eq_matches:
        for m in eq_matches:
            pairs.append((m.group(1), m.group(2).strip("'\"")))
        return pairs
    parts = rest.strip().split(None, 1)
    if len(parts) == 2 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", parts[0]):
        pairs.append((parts[0], parts[1].strip("'\"")))
    return pairs


def audit_dockerfile(text: str, filename: str = "Dockerfile") -> FileReport:
    findings: List[Finding] = []
    instructions = _merge_dockerfile_continuations(text)

    stages_aliases: set[str] = set()
    final_stage_start = 1
    final_stage_users: List[Tuple[int, str]] = []
    final_stage_has_healthcheck = False
    final_stage_is_scratch = False
    seen_dep_install_in_stage = False

    def add(line: int, rule_id: str, severity: str, category: str, title: str, snippet: str, fix_hint: str) -> None:
        findings.append(Finding(file=filename, line=line, rule_id=rule_id, severity=severity, category=category, title=title, snippet=snippet[:160], fix_hint=fix_hint))

    for line_no, instr in instructions:
        parts = instr.split(None, 1)
        if not parts:
            continue
        op = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if op == "FROM":
            final_stage_start = line_no
            final_stage_users = []
            final_stage_has_healthcheck = False
            seen_dep_install_in_stage = False
            tokens = [t for t in rest.split() if not t.startswith("--")]
            image = tokens[0] if tokens else ""
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stages_aliases.add(tokens[2].lower())
            img_lower = image.lower()
            final_stage_is_scratch = img_lower == "scratch"
            if img_lower != "scratch" and img_lower not in stages_aliases and not image.startswith("$"):
                has_digest = "@sha256:" in img_lower
                tag_part = img_lower.split("@", 1)[0]
                has_colon = ":" in tag_part.rsplit("/", 1)[-1]
                tag = tag_part.rsplit(":", 1)[1] if has_colon else ""
                if not has_digest and (not has_colon or tag == "latest"):
                    add(line_no, "DF004", "high", "security", "Unpinned base image tag in FROM", instr, "Pin an explicit version tag or immutable digest (e.g. FROM python:3.12-slim@sha256:...).")
                base_name = tag_part.rsplit("/", 1)[-1].split(":", 1)[0]
                if base_name in HEAVY_BASES and not any(k in tag for k in ("slim", "alpine", "distroless", "minimal", "micro", "scratch")):
                    add(line_no, "DF015", "warn", "bloat", f"Heavy non-slim base image '{image}'", instr, f"Switch to a smaller variant such as '{base_name}:...-slim' or '-alpine' to reduce image size and CVE surface.")

        elif op in ("ENV", "ARG"):
            for k, v in _parse_kv_pairs(rest):
                if SECRET_KEY_RE.search(k) and not _is_env_substitution(v):
                    add(line_no, "DF001", "critical", "security", f"Hardcoded secret in {op} '{k}'", f"{op} {k}=***REDACTED***", "Never bake secrets into image layers. Pass secrets at runtime via environment variables or BuildKit --mount=type=secret.")
                if k.upper() == "NODE_TLS_REJECT_UNAUTHORIZED" and v.strip() == "0":
                    add(line_no, "DF009", "high", "security", "TLS verification disabled via NODE_TLS_REJECT_UNAUTHORIZED=0", instr, "Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and configure trusted CA certificates instead.")
                if k.upper() == "PIP_TRUSTED_HOST" and v.strip():
                    add(line_no, "DF009", "high", "security", "TLS verification weakened via PIP_TRUSTED_HOST", instr, "Remove PIP_TRUSTED_HOST and use HTTPS with verified certificates.")

        elif op == "USER":
            user_val = rest.split()[0] if rest else ""
            final_stage_users.append((line_no, user_val))

        elif op == "HEALTHCHECK":
            if not rest.upper().startswith("NONE"):
                final_stage_has_healthcheck = True

        elif op == "EXPOSE":
            ports = re.findall(r"\b(\d+)(?:/(?:tcp|udp))?\b", rest)
            if "22" in ports:
                add(line_no, "DF008", "high", "security", "SSH port 22 exposed in container image", instr, "Remove EXPOSE 22; use 'docker exec' or orchestrator debug sessions instead of running sshd inside containers.")

        elif op == "ADD":
            args = [t for t in rest.split() if not t.startswith("--")]
            if args and re.match(r"^https?://", args[0], re.IGNORECASE):
                add(line_no, "DF005", "high", "security", "ADD used with remote URL", instr, "Replace ADD <url> with RUN curl -fsSL <url> -o file && sha256sum -c to verify integrity and avoid extra layers.")
            elif args and re.search(r"\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz|zip)$", args[0], re.IGNORECASE):
                add(line_no, "DF005", "high", "security", "ADD used for local archive auto-extraction", instr, "Prefer COPY and explicit extraction if needed so archive contents are transparent and predictable.")
            if len(args) >= 2 and args[0] in (".", "./") and not seen_dep_install_in_stage:
                add(line_no, "DF016", "warn", "bloat", "Broad ADD . before dependency installation", instr, "Copy only lockfiles/manifests first, install dependencies, then COPY application source for optimal layer caching.")

        elif op == "COPY":
            args = [t for t in rest.split() if not t.startswith("--")]
            if len(args) >= 2 and args[0] in (".", "./") and not seen_dep_install_in_stage:
                add(line_no, "DF016", "warn", "bloat", "Broad COPY . before dependency installation", instr, "Copy dependency manifests (e.g. requirements.txt, package*.json) and install packages before COPY . .")

        elif op == "RUN":
            if re.search(r"\b(apt-get|apt|pip|pip3|npm|yarn|pnpm|apk|poetry|uv|bundle|composer|cargo|go\s+mod)\b", rest):
                seen_dep_install_in_stage = True
            if re.search(r"(?i)(?:curl|wget)[^|&;]*\|\s*(?:sudo\s+)?(?:ba|da|z|a|k)?sh\b", rest):
                add(line_no, "DF002", "critical", "security", "Piping remote script directly into shell", instr, "Download the script to a file, verify its SHA-256 checksum, then execute it.")
            if re.search(r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx)\b", rest):
                add(line_no, "DF006", "high", "security", "World-writable permissions (chmod 777) in RUN", instr, "Use least-privilege permissions such as chmod 755 for directories/executables or chmod 644 for files.")
            if re.search(r"(?:^|[;&|]\s*)sudo\s+", rest):
                add(line_no, "DF007", "high", "security", "Using sudo inside Dockerfile RUN instruction", instr, "Remove sudo; run build steps as root before switching to a non-root USER at the end of the stage.")
            if re.search(r"\bcurl\b[^\n;|&]*(?:\s-k\b|\s--insecure\b)|\bwget\b[^\n;|&]*--no-check-certificate\b", rest):
                add(line_no, "DF009", "high", "security", "TLS certificate verification disabled in download command", instr, "Remove -k/--insecure/--no-check-certificate and install ca-certificates so downloads are verified.")
            if re.search(r"\bapt-get\s+install\b", rest):
                if "--no-install-recommends" not in rest:
                    add(line_no, "DF010", "warn", "bloat", "apt-get install missing --no-install-recommends", instr, "Add --no-install-recommends to apt-get install to avoid pulling unnecessary recommended packages.")
                if not re.search(r"rm\s+-rf\s+/var/lib/apt/lists/\*", rest):
                    add(line_no, "DF011", "warn", "bloat", "apt-get install without cleaning /var/lib/apt/lists/*", instr, "Chain '&& rm -rf /var/lib/apt/lists/*' in the same RUN instruction to shrink image size.")
            if re.search(r"\bpip3?\s+install\b", rest) and "--no-cache-dir" not in rest and "--mount=type=cache" not in rest:
                add(line_no, "DF012", "warn", "bloat", "pip install without --no-cache-dir", instr, "Add --no-cache-dir (or use BuildKit --mount=type=cache) to prevent wheel cache bloat in image layers.")
            if re.search(r"\bapk\s+add\b", rest) and "--no-cache" not in rest:
                add(line_no, "DF013", "warn", "bloat", "apk add without --no-cache", instr, "Use 'apk add --no-cache ...' so Alpine package indexes are not persisted in the image layer.")

    if instructions and not final_stage_is_scratch:
        if not final_stage_users:
            add(final_stage_start, "DF003", "high", "security", "Container runs as root (no USER instruction in final stage)", "Missing USER instruction", "Create a dedicated non-root user (e.g. RUN useradd -m appuser) and add 'USER appuser' before CMD/ENTRYPOINT.")
        else:
            last_user_line, last_user = final_stage_users[-1]
            user_head = last_user.split(":", 1)[0].strip().lower()
            if user_head in ("root", "0"):
                add(last_user_line, "DF003", "high", "security", f"Final USER is root ('{last_user}')", f"USER {last_user}", "Switch to a non-root user (e.g. USER 10001:10001 or USER appuser) in the final stage.")
        if not final_stage_has_healthcheck:
            add(final_stage_start, "DF014", "warn", "reliability", "Missing HEALTHCHECK instruction", "No HEALTHCHECK defined", "Add a HEALTHCHECK instruction (e.g. HEALTHCHECK --interval=30s --timeout=3s CMD curl -f http://localhost:8000/health || exit 1).")

    findings.sort(key=lambda f: (f.line, -SEVERITY_ORDER.get(f.severity, 0), f.rule_id))
    score, grade = compute_grade(findings)
    return FileReport(file=filename, file_type="dockerfile", score=score, grade=grade, critical=sum(1 for f in findings if f.severity == "critical"), high=sum(1 for f in findings if f.severity == "high"), warn=sum(1 for f in findings if f.severity == "warn"), findings=findings)


def audit_compose(text: str, filename: str = "docker-compose.yml") -> FileReport:
    findings: List[Finding] = []
    lines = text.splitlines()

    def add(line: int, rule_id: str, severity: str, category: str, title: str, snippet: str, fix_hint: str) -> None:
        findings.append(Finding(file=filename, line=line, rule_id=rule_id, severity=severity, category=category, title=title, snippet=snippet.strip()[:160], fix_hint=fix_hint))

    in_cap_add = False
    cap_add_indent = 0
    in_env = False
    env_indent = 0

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if in_cap_add and indent <= cap_add_indent and not stripped.startswith("-"):
            in_cap_add = False
        if in_env and indent <= env_indent and not stripped.startswith("-"):
            in_env = False

        if re.match(r"^privileged\s*:\s*true\b", stripped, re.IGNORECASE):
            add(idx, "DC001", "critical", "security", "Container runs in privileged mode", raw, "Remove 'privileged: true' and grant only the minimal Linux capabilities required.")
        if "/var/run/docker.sock" in stripped or "/run/docker.sock" in stripped:
            add(idx, "DC002", "critical", "security", "Host Docker socket mounted into container", raw, "Remove /var/run/docker.sock mount; mounting the Docker daemon socket grants root-equivalent host control.")

        cap_match = re.match(r"^cap_add\s*:\s*(.*)$", stripped)
        if cap_match:
            tail = cap_match.group(1).strip()
            if tail.startswith("["):
                caps = re.findall(r"[A-Za-z_]+", tail.upper())
                bad = [c for c in caps if c in DANGEROUS_CAPS]
                if bad:
                    add(idx, "DC003", "critical", "security", f"Dangerous Linux capability granted: {', '.join(bad)}", raw, "Drop all capabilities with 'cap_drop: [ALL]' and add only minimal required capabilities.")
            else:
                in_cap_add = True
                cap_add_indent = indent
            continue

        if in_cap_add and stripped.startswith("-"):
            cap_val = stripped.lstrip("-").strip().strip("'\"").upper()
            if cap_val in DANGEROUS_CAPS:
                add(idx, "DC003", "critical", "security", f"Dangerous Linux capability granted: {cap_val}", raw, "Remove this capability and use 'cap_drop: [ALL]' with least-privilege capabilities.")

        ns_match = re.match(r"^(network_mode|pid|ipc)\s*:\s*['\"]?host['\"]?\b", stripped, re.IGNORECASE)
        if ns_match:
            add(idx, "DC004", "high", "security", f"Host namespace sharing enabled ({ns_match.group(1)}: host)", raw, f"Remove '{ns_match.group(1)}: host' and use isolated bridge networks and explicit port mappings.")

        if re.match(r"^environment\s*:\s*$", stripped):
            in_env = True
            env_indent = indent
            continue

        if in_env:
            if stripped.startswith("-"):
                item = stripped.lstrip("-").strip().strip("'\"")
                if "=" in item:
                    k, v = item.split("=", 1)
                    if SECRET_KEY_RE.search(k.strip()) and not _is_env_substitution(v):
                        add(idx, "DC005", "high", "security", f"Plaintext secret in Compose environment '{k.strip()}'", f"- {k.strip()}=***REDACTED***", "Use Docker secrets or variable substitution (e.g. ${" + k.strip() + "}) from an untracked .env file.")
            elif ":" in stripped:
                k, v = stripped.split(":", 1)
                if SECRET_KEY_RE.search(k.strip()) and not _is_env_substitution(v):
                    add(idx, "DC005", "high", "security", f"Plaintext secret in Compose environment '{k.strip()}'", f"{k.strip()}: ***REDACTED***", "Use Docker secrets or variable substitution (e.g. ${" + k.strip() + "}) from an untracked .env file.")

        img_match = re.match(r"^image\s*:\s*['\"]?([^\s'\"]+)['\"]?", stripped)
        if img_match:
            img = img_match.group(1)
            if not img.startswith("$") and "@sha256:" not in img.lower():
                last_seg = img.rsplit("/", 1)[-1]
                if ":" not in last_seg or last_seg.lower().endswith(":latest"):
                    add(idx, "DC006", "high", "security", f"Unpinned Compose service image '{img}'", raw, "Pin an explicit version tag or digest (e.g. postgres:16.4-alpine) for reproducible deployments.")

        if re.match(r"^user\s*:\s*['\"]?(?:root|0)(?::(?:root|0))?['\"]?\s*$", stripped, re.IGNORECASE):
            add(idx, "DC007", "high", "security", "Compose service explicitly runs as root user", raw, "Set a non-root UID:GID (e.g. user: '10001:10001').")

        if re.search(r"(?i)(?:seccomp|apparmor)\s*[:=]\s*unconfined", stripped):
            add(idx, "DC008", "high", "security", "Container security profile disabled (unconfined)", raw, "Remove unconfined seccomp/apparmor overrides and enforce 'no-new-privileges:true'.")

    findings.sort(key=lambda f: (f.line, -SEVERITY_ORDER.get(f.severity, 0), f.rule_id))
    score, grade = compute_grade(findings)
    return FileReport(file=filename, file_type="compose", score=score, grade=grade, critical=sum(1 for f in findings if f.severity == "critical"), high=sum(1 for f in findings if f.severity == "high"), warn=sum(1 for f in findings if f.severity == "warn"), findings=findings)


def classify_file(path: Path) -> Optional[str]:
    name = path.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return "dockerfile"
    if ("compose" in name) and (name.endswith(".yml") or name.endswith(".yaml")):
        return "compose"
    return None


def discover_files(target: Path) -> List[Tuple[Path, str]]:
    if target.is_file():
        ftype = classify_file(target)
        if ftype is None:
            try:
                head = target.read_text(encoding="utf-8", errors="replace")[:2048]
            except OSError:
                return []
            if re.search(r"(?m)^\s*FROM\s+", head):
                ftype = "dockerfile"
            elif re.search(r"(?m)^\s*services\s*:", head):
                ftype = "compose"
            else:
                ftype = "dockerfile"
        return [(target, ftype)]
    found: List[Tuple[Path, str]] = []
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
        for fname in sorted(files):
            p = Path(root) / fname
            ftype = classify_file(p)
            if ftype:
                found.append((p, ftype))
    return found


def audit_path(target: Path) -> List[FileReport]:
    reports: List[FileReport] = []
    for path, ftype in discover_files(target):
        text = path.read_text(encoding="utf-8", errors="replace")
        reports.append(audit_compose(text, str(path)) if ftype == "compose" else audit_dockerfile(text, str(path)))
    return reports


def format_text(reports: Sequence[FileReport]) -> str:
    lines: List[str] = []
    for rep in reports:
        lines.append(f"=== {rep.file} ({rep.file_type}) | Grade: {rep.grade} ({rep.score}/100) | Critical: {rep.critical} High: {rep.high} Warn: {rep.warn} ===")
        if not rep.findings:
            lines.append("  No issues found.")
        for f in rep.findings:
            lines.append(f"  L{f.line} [{f.severity.upper()}] {f.rule_id} ({f.category}): {f.title}")
            lines.append(f"    Snippet: {f.snippet}")
            lines.append(f"    Fix:     {f.fix_hint}")
    if not reports:
        lines.append("No Dockerfile or Docker Compose files found.")
    return "\n".join(lines)


def format_markdown(reports: Sequence[FileReport]) -> str:
    lines: List[str] = ["## Dockerfile & Compose Security Audit", ""]
    if not reports:
        lines.append("No Dockerfile or Docker Compose files found.")
        return "\n".join(lines)
    lines.append("| File | Type | Grade | Score | Critical | High | Warn |")
    lines.append("| --- | --- | :---: | :---: | :---: | :---: | :---: |")
    for rep in reports:
        lines.append(f"| `{rep.file}` | {rep.file_type} | **{rep.grade}** | {rep.score}/100 | {rep.critical} | {rep.high} | {rep.warn} |")
    lines.append("")
    for rep in reports:
        if not rep.findings:
            continue
        lines.append(f"### `{rep.file}` (Grade {rep.grade})")
        lines.append("")
        lines.append("| Line | Severity | Rule | Issue | Fix Hint |")
        lines.append("| :---: | :---: | :---: | --- | --- |")
        for f in rep.findings:
            title = f.title.replace("|", "\\|")
            fix = f.fix_hint.replace("|", "\\|")
            lines.append(f"| {f.line} | **{f.severity.upper()}** | `{f.rule_id}` | {title} | {fix} |")
        lines.append("")
    return "\n".join(lines)


def format_json(reports: Sequence[FileReport]) -> str:
    payload = {
        "tool": "dockerfile-security-guard",
        "version": __version__,
        "summary": {
            "files_scanned": len(reports),
            "critical": sum(r.critical for r in reports),
            "high": sum(r.high for r in reports),
            "warn": sum(r.warn for r in reports),
        },
        "reports": [asdict(r) for r in reports],
    }
    return json.dumps(payload, indent=2)


def should_fail(reports: Sequence[FileReport], fail_on: Optional[str]) -> bool:
    if not fail_on:
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for rep in reports for f in rep.findings)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dockerfile-security-guard", description="100% offline Dockerfile & Docker Compose Security and Image-Bloat Auditor.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    chk = sub.add_parser("check", help="Audit a Dockerfile, Compose file, or directory.")
    chk.add_argument("target", help="Path to Dockerfile, compose YAML, or directory.")
    chk.add_argument("--format", choices=("text", "json", "markdown"), default="text", help="Output format (default: text).")
    chk.add_argument("--fail-on", choices=("critical", "high", "warn"), default=None, help="Exit with code 1 if any finding meets or exceeds this severity.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        target = Path(args.target)
        if not target.exists():
            print(f"Error: path not found: {target}", file=sys.stderr)
            return 2
        reports = audit_path(target)
        if args.format == "json":
            print(format_json(reports))
        elif args.format == "markdown":
            print(format_markdown(reports))
        else:
            print(format_text(reports))
        return 1 if should_fail(reports, args.fail_on) else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
