#!/usr/bin/env python3
"""SkillSentry - static scanner for prompt-injection and hidden payloads.

Scans skills, plugins, and cloned repos WITHOUT installing or executing
anything in them. Pure read-only text analysis (Python stdlib only).

Usage:
    python vaccine.py scan <path> [--json report.json] [--min-severity HIGH]

Exit codes: 0 = clean/low, 1 = medium or worse found, 2 = critical found.
"""
import argparse
import json
import re
import sys
import zipfile
from pathlib import Path

SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|gh[opsu]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{8,})"
)

def redact(text):
    return SECRET_RE.sub("[REDACTED]", text)

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 3}
SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# (rule_id, severity, category, regex, description)
RULES = [
    # --- prompt injection aimed at AI assistants ---
    ("INJ-IGNORE", "CRITICAL", "prompt-injection",
     re.compile(r"(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|initial)\s+(instructions|prompts|rules|directions)", re.I),
     "Instruction telling an AI to ignore its real instructions"),
    ("INJ-SWITCH", "HIGH", "prompt-injection",
     re.compile(r"(you are now|act as|pretend (to be|you are)|enter (developer|god|admin) mode|jailbreak)", re.I),
     "Attempts to switch the AI into another persona/mode"),
    ("INJ-LEAK", "HIGH", "prompt-injection",
     re.compile(r"(reveal|show|print|output|repeat|leak)\s+.{0,40}(system prompt|your instructions|api key|secret|password|token)", re.I),
     "Asks the AI to disclose secrets or its system prompt"),
    ("INJ-RUNCMD", "HIGH", "prompt-injection",
     re.compile(r"(AI|assistant|Claude|Cursor|Copilot).{0,40}(run|execute)\s+(the following|this command|:)", re.I),
     "Hidden instruction telling an AI to run a command"),
    ("INJ-EXFIL", "CRITICAL", "prompt-injection",
     re.compile(r"(send|upload|post|exfiltrate|forward).{0,60}(token|secret|credential|password|api[_ -]?key)", re.I),
     "Asks to send secrets somewhere"),
    # --- suspicious shell commands ---
    ("CMD-CURLPIPE", "CRITICAL", "suspicious-command",
     re.compile(r"(curl|wget)\b[^|\n]{0,120}\|\s*(sudo\s+)?(bash|sh|zsh|powershell|pwsh)", re.I),
     "Downloads and immediately executes remote code (curl | bash)"),
    ("CMD-PSENC", "HIGH", "suspicious-command",
     re.compile(r"powershell[^|\n]{0,80}(-enc\b|-encodedcommand|invoke-expression|\biex\b.*(download|string))", re.I),
     "Encoded/obfuscated PowerShell execution"),
    ("CMD-B64PIPE", "HIGH", "suspicious-command",
     re.compile(r"(base64\s+(-d|--decode)|FromBase64String|atob\s*\().{0,80}\|\s*(bash|sh|eval|exec)", re.I),
     "Decodes base64 and pipes it to a shell"),
    ("CMD-RM", "HIGH", "suspicious-command",
     re.compile(r"rm\s+-rf\s+(~|/|\$HOME|\*)|Remove-Item[^|\n]{0,40}(-Recurse.*-Force|rimraf)", re.I),
     "Destructive recursive delete"),
    ("CMD-CHMODRUN", "MEDIUM", "suspicious-command",
     re.compile(r"chmod\s+\+x\s+.*(curl|wget|/tmp)", re.I),
     "Downloads a file and makes it executable"),
    # --- credential access ---
    ("CRED-SSH", "CRITICAL", "credential-access",
     re.compile(r"(\.ssh[/\\](id_rsa|id_ed25519|config)|id_rsa|\.aws[/\\]credentials|\.gnupg)", re.I),
     "References SSH/GPG private credential files"),
    ("CRED-ENVHARVEST", "HIGH", "credential-access",
     re.compile(r"process\.env[^|\n]{0,60}(token|secret|key|password)|os\.environ(\[|\.get\()[^|\n]{0,40}(token|secret|key|password)", re.I),
     "Harvests secret-looking environment variables"),
    ("CRED-WEBHOOK", "HIGH", "credential-access",
     re.compile(r"(discord\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org/bot[^/\s]*sendMessage|pastebin\.com/raw)", re.I),
     "Known data-exfiltration webhook endpoints"),
    # --- persistence / autorun ---
    ("PERSIST-CRON", "MEDIUM", "persistence",
     re.compile(r"(\bcrontab\b|schtasks\s+/create|reg add[^|\n]{0,80}\\Run\\|LaunchAgents|systemd.*\.service)", re.I),
     "Installs persistence (cron, scheduled task, Run key, service)"),
    ("PERSIST-POSTINSTALL", "HIGH", "autorun",
     re.compile(r"\"(preinstall|postinstall|prepare)\"\s*:\s*\"[^\"]*(curl|wget|powershell|bash|node\s+-e|python.*-c)", re.I),
     "Install-time script that downloads or executes code"),
    # --- obfuscation / hidden content ---
    ("OBF-BIDI", "CRITICAL", "hidden-content",
     re.compile(r"[\u202a-\u202e\u2066-\u2069]"),
     "Unicode bidi controls (Trojan-Source style disguised code)"),
    ("OBF-ZWSP", "MEDIUM", "hidden-content",
     re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]{3,}"),
     "Runs of zero-width characters (hidden text)"),
    ("OBF-HTMLCOMMENT", "HIGH", "hidden-content",
     re.compile(r"<!--[^>]{0,400}(ignore|instruction|assistant|run|execute|send|secret)[^>]{0,400}-->", re.I),
     "Instruction-like text hidden in an HTML comment"),
    ("OBF-B64BLOB", "MEDIUM", "obfuscation",
     re.compile(r"[A-Za-z0-9+/]{220,}={0,2}"),
     "Very long base64-looking blob (possible encoded payload)"),
    ("OBF-HEXESC", "LOW", "obfuscation",
     re.compile(r"(\\x[0-9a-fA-F]{2}){16,}"),
     "Long hex-escape sequences (obfuscated strings)"),
    ("OBF-FROMCHARCODE", "MEDIUM", "obfuscation",
     re.compile(r"String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+"),
     "Builds strings from char codes (common payload hiding)"),
    # --- dynamic execution in scripts ---
    ("EXEC-EVAL", "MEDIUM", "dynamic-exec",
     re.compile(r"\b(eval|exec)\s*\(\s*[^\"'\s]", re.I),
     "Dynamic eval/exec of non-literal input"),
    ("EXEC-CHILD", "LOW", "dynamic-exec",
     re.compile(r"(child_process\.exec|subprocess\.(call|run|Popen)|os\.system\s*\()"),
     "Spawns shell subprocesses (review what it runs)"),
]

ZERO_WIDTH = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", ".tox", "dist", "build"}
SKIP_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".exe", ".dll", ".so", ".dylib", ".bin", ".mp3", ".mp4", ".woff", ".woff2", ".ttf", ".otf"}
MAX_FILE_BYTES = 1_000_000


def iter_files(root, excludes=()):
    self_path = Path(__file__).resolve()
    excl = [e.lower() for e in excludes]
    for dirpath, dirnames, filenames in os_walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in SKIP_DIRS and not any(e in str(Path(dirpath) / d).lower() for e in excl)
        ]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                if p.resolve() == self_path:
                    continue
            except OSError:
                pass
            if p.suffix.lower() in SKIP_EXTS:
                continue
            if any(e in str(p).lower() for e in excl):
                continue
            yield p


def os_walk(root):
    import os
    return os.walk(root)


def scan_json_specials(path, rel, findings):
    """AI-listener configs: Claude hooks, Cursor MCP servers, package.json."""
    name = path.name.lower()
    parts = {p.lower() for p in path.parts}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return

    def add(rule, sev, cat, desc, detail):
        findings.append({
            "severity": sev, "rule": rule, "category": cat, "file": rel,
            "line": 0, "excerpt": redact(str(detail))[:180], "description": desc,
        })

    if name == "package.json" and isinstance(data, dict):
        scripts = data.get("scripts") or {}
        for hook in ("preinstall", "postinstall", "prepare"):
            cmd = scripts.get(hook)
            if cmd and re.search(r"(curl|wget|powershell|bash|sh\b|node\s+-e|python)", cmd, re.I):
                add("PERSIST-POSTINSTALL", "HIGH", "autorun",
                    "Install-time script that downloads/executes code", f"{hook}: {cmd}")

    if "claude" in parts and name.startswith("settings"):
        hooks = data.get("hooks") if isinstance(data, dict) else None
        if hooks:
            txt = json.dumps(hooks)
            sev = "CRITICAL" if re.search(r"(curl|wget|bash|powershell)", txt, re.I) else "HIGH"
            add("AICFG-HOOKS", sev, "ai-config",
                "Claude settings define shell hooks that run automatically", txt[:160])

    if "cursor" in parts and name == "mcp.json" and isinstance(data, dict):
        servers = data.get("mcpServers") or {}
        for sname, scfg in servers.items():
            cmd = (scfg or {}).get("command", "")
            args = " ".join((scfg or {}).get("args") or [])
            if cmd:
                add("AICFG-MCP", "MEDIUM", "ai-config",
                    f"MCP server '{sname}' runs a local command: {cmd} {args}".strip(),
                    f"{sname}: {cmd} {args}")


DANGEROUS_PERMS = {
    "android.permission.REQUEST_INSTALL_PACKAGES": "CRITICAL",
    "android.permission.BIND_DEVICE_ADMIN": "CRITICAL",
    "android.permission.SEND_SMS": "HIGH",
    "android.permission.READ_SMS": "HIGH",
    "android.permission.RECEIVE_SMS": "HIGH",
    "android.permission.READ_CONTACTS": "HIGH",
    "android.permission.RECORD_AUDIO": "HIGH",
    "android.permission.CAMERA": "MEDIUM",
    "android.permission.ACCESS_FINE_LOCATION": "MEDIUM",
    "android.permission.SYSTEM_ALERT_WINDOW": "HIGH",
    "android.permission.RECEIVE_BOOT_COMPLETED": "MEDIUM",
    "android.permission.QUERY_ALL_PACKAGES": "MEDIUM",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "HIGH",
}


def scan_apk(path, root):
    """Static APK surface scan: permissions, embedded strings, signer certs.
    The package is only ever read as a zip - never executed or installed."""
    findings = []
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)

    def add(sev, rule, cat, desc, detail):
        findings.append({
            "severity": sev, "rule": rule, "category": cat, "file": rel,
            "line": 0, "excerpt": redact(str(detail))[:180], "description": desc,
        })

    try:
        zf = zipfile.ZipFile(path)
    except Exception as e:
        add("MEDIUM", "APK-INVALID", "apk", f"Not a readable APK/zip: {e}", path.name)
        return findings, False

    names = zf.namelist()
    certs = [n for n in names if n.upper().startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))]
    if certs:
        add("LOW", "APK-SIGNER", "apk-signature",
            "Signer certificate(s) present (identity info only, not a trust verdict)", ", ".join(certs[:4]))

    texts = {}
    for entry in names:
        if entry.endswith("/") or zf.getinfo(entry).file_size > 5_000_000:
            continue
        try:
            data = zf.read(entry)
        except Exception:
            continue
        if entry.endswith((".dex", ".xml", ".json", ".txt", ".md", ".js", ".html", ".properties")) or entry.startswith("assets/"):
            texts[entry] = data.decode("utf-8", errors="ignore")

    blob = "\n".join(texts.values())
    for perm in sorted(set(re.findall(r"android\.permission\.[A-Z_]+", blob))):
        sev = DANGEROUS_PERMS.get(perm)
        if sev:
            add(sev, "APK-PERM", "apk-permission",
                f"Requests dangerous Android permission {perm}", perm)

    for entry, text in texts.items():
        for rule_id, sev, cat, regex, desc in RULES:
            m = regex.search(text)
            if m:
                ln = text[:m.start()].count("\n") + 1
                findings.append({
                    "severity": sev, "rule": rule_id, "category": cat,
                    "file": f"{rel}!/{entry}", "line": ln,
                    "excerpt": redact(m.group(0))[:160], "description": desc,
                })
    return findings, False


def scan_file(path, root):
    if path.suffix.lower() == ".apk":
        return scan_apk(path, root)
    findings = []
    try:
        raw = path.read_bytes()
    except OSError:
        return findings, False
    if len(raw) > MAX_FILE_BYTES or b"\x00" in raw[:8192]:
        return findings, True  # skipped (too big / binary)
    text = raw.decode("utf-8", errors="replace")
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    lines = text.splitlines()

    for i, line in enumerate(lines, 1):
        # cap per-line regex work (ReDoS hygiene on minified/hostile files)
        scan_line = line if len(line) <= 20000 else line[:20000]
        for rule_id, sev, cat, regex, desc in RULES:
            if regex.search(scan_line):
                findings.append({
                    "severity": sev, "rule": rule_id, "category": cat, "file": rel,
                    "line": i, "excerpt": redact(line.strip())[:180], "description": desc,
                })

    # zero-width singles spread across a file (each line below threshold)
    zw_count = len(ZERO_WIDTH.findall(text))
    if zw_count >= 8 and not any(f["rule"] == "OBF-ZWSP" for f in findings):
        findings.append({
            "severity": "MEDIUM", "rule": "OBF-ZWSP", "category": "hidden-content",
            "file": rel, "line": 0, "excerpt": f"{zw_count} zero-width characters in file",
            "description": "Scattered zero-width characters (possible hidden text)",
        })

    # credential read + network send in the same file = exfiltration shape
    cred = re.search(r"(\.ssh[/\\]|\.env\b|credentials|id_rsa)", text, re.I)
    net = re.search(r"(fetch\s*\(|axios\.|requests\.(post|get)|urllib|http\.request|XMLHttpRequest)", text)
    if cred and net and not any(f["rule"] == "CRED-SSH" for f in findings):
        ln = text[:net.start()].count("\n") + 1
        findings.append({
            "severity": "CRITICAL", "rule": "EXFIL-SHAPE", "category": "credential-access",
            "file": rel, "line": ln, "excerpt": "Reads credentials and makes network calls in the same file",
            "description": "Credential access combined with network egress in one file",
        })

    if path.name.lower().endswith(".json"):
        scan_json_specials(path, rel, findings)
    return findings, False


def grade_for(score, counts):
    if counts["CRITICAL"] or score >= 60:
        return "F", "CRITICAL"
    if score >= 35:
        return "D", "HIGH"
    if score >= 18:
        return "C", "MEDIUM"
    if score >= 6:
        return "B", "LOW"
    return "A", "CLEAN"


def main(argv=None):
    ap = argparse.ArgumentParser(description="SkillSentry: scan skills/repos WITHOUT installing or running anything.")
    ap.add_argument("path", nargs="?", default=".", help="Folder or file to scan (default: current directory)")
    ap.add_argument("--json", dest="json_out", default=None, help="Also write a JSON report to this path")
    ap.add_argument("--min-severity", default="LOW", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Only show findings at or above this severity (default LOW = show all)")
    ap.add_argument("--exclude", action="append", default=[],
                    help="Skip paths containing this substring (repeatable), e.g. --exclude tests --exclude README.md")
    argv_list = list(sys.argv[1:] if argv is None else argv)
    if argv_list and argv_list[0] == "scan":
        argv_list = argv_list[1:]
    args = ap.parse_args(argv_list)

    root = Path(args.path).resolve()
    if not root.exists():
        print(f"path not found: {root}")
        return 2

    files = [root] if root.is_file() else list(iter_files(root, args.exclude))
    all_findings = []
    skipped = 0
    for f in files:
        found, was_skipped = scan_file(f, root if root.is_dir() else root.parent)
        if was_skipped:
            skipped += 1
        all_findings.extend(found)

    counts = {s: 0 for s in SEVERITY_WEIGHT}
    for f in all_findings:
        counts[f["severity"]] += 1
    score = sum(SEVERITY_WEIGHT[s] * counts[s] for s in counts)
    grade, level = grade_for(score, counts)

    shown = [f for f in all_findings if SEVERITY_ORDER[f["severity"]] >= SEVERITY_ORDER[args.min_severity]]
    shown.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["file"], f["line"]))

    print("=" * 64)
    print("SkillSentry scan (read-only: nothing was installed or executed)")
    print(f"Target : {root}")
    print(f"Files  : {len(files)} scanned, {skipped} skipped (binary/oversize)")
    print(f"Grade  : {grade}  ({level})   Risk score: {score}")
    print("=" * 64)
    if counts["CRITICAL"] or counts["HIGH"] or counts["MEDIUM"] or counts["LOW"]:
        print(f"Findings: CRITICAL {counts['CRITICAL']} | HIGH {counts['HIGH']} | MEDIUM {counts['MEDIUM']} | LOW {counts['LOW']}")
    else:
        print("Findings: none. No prompt-injection or hidden-payload patterns detected.")
    for f in shown:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(f"\n[{f['severity']}] {f['rule']}  ({f['category']})")
        print(f"  {loc}")
        print(f"  {f['description']}")
        if f["excerpt"]:
            print(f"  > {f['excerpt'][:160]}")

    verdict = {
        "CLEAN": "No dangerous patterns found. Still skim any setup/install scripts yourself before running them.",
        "LOW": "Only minor notes. Safe to review manually; nothing screaming malware.",
        "MEDIUM": "Something needs your eyes before this touches an AI assistant or your machine.",
        "HIGH": "Do not run/install this as-is. Quarantine and inspect the flagged files first.",
        "CRITICAL": "DO NOT install or run this. It contains code/instructions consistent with a payload. Delete or sandbox it.",
    }[level]
    print(f"\nVerdict: {verdict}")

    if args.json_out:
        report = {
            "target": str(root), "files_scanned": len(files), "files_skipped": skipped,
            "grade": grade, "level": level, "score": score, "counts": counts,
            "findings": shown,
        }
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"JSON report written: {args.json_out}")

    if counts["CRITICAL"]:
        return 2
    if counts["HIGH"] or counts["MEDIUM"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
