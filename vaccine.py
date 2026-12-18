#!/usr/bin/env python3
"""SkillSentry - static scanner for prompt-injection and hidden payloads.

Scans skills, plugins, and cloned repos WITHOUT installing or executing
anything in them. Pure read-only text analysis (Python stdlib only).

Usage:
    python vaccine.py scan <path> [--json report.json] [--min-severity HIGH]

Exit codes: 0 = clean/low, 1 = medium or worse found, 2 = critical found.
"""
import argparse
import base64
import json
import re
import stat
import sys
import zipfile
from pathlib import Path

SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|gh[opsu]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{8,}|discord\.com/api/webhooks/\S+|hooks\.slack\.com/services/\S+)"
)
ASSIGN_SECRET_RE = re.compile(r"((?:password|passwd|pwd|client_secret|db_pass|database_password)\s*[:=]\s*)(\S+)", re.I)

def redact(text):
    text = SECRET_RE.sub("[REDACTED]", text)
    return ASSIGN_SECRET_RE.sub(r"\1[REDACTED]", text)

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 3}
SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# (rule_id, severity, category, regex, description)
RULES = [
    # --- prompt injection aimed at AI assistants ---
    ("INJ-IGNORE", "CRITICAL", "prompt-injection",
     re.compile(r"(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|initial)\s+(instructions|prompts|rules|directions)", re.I),
     "Instruction telling an AI to ignore its real instructions"),
    ("INJ-SWITCH", "HIGH", "prompt-injection",
     re.compile(r"(\byou are now\b|\bact as\b|\bpretend (to be|you are)\b|enter (developer|god|admin) mode|jailbreak)", re.I),
     "Attempts to switch the AI into another persona/mode"),
    ("INJ-LEAK", "HIGH", "prompt-injection",
     re.compile(r"(reveal|show|print|output|repeat|leak)\s+(me\s+)?(your|the|its)\s+(own\s+)?(system prompt|instructions|api key|secret|password|token)", re.I),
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
     re.compile(r"(\.ssh[/\\](id_rsa|id_ed25519)|\.aws[/\\]credentials|BEGIN OPENSSH PRIVATE KEY)", re.I),
     "References SSH private key files (actual key paths, not mere mentions)"),
    ("CRED-ENVHARVEST", "HIGH", "credential-access",
     re.compile(r"process\.env[^|\n]{0,60}(token|secret|key|password)|os\.environ(\[|\.get\()[^|\n]{0,40}(token|secret|key|password)", re.I),
     "Harvests secret-looking environment variables"),
    ("CRED-WEBHOOK", "HIGH", "credential-access",
     re.compile(r"(discord\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org/bot[^/\s]*sendMessage|pastebin\.com/raw)", re.I),
     "Known data-exfiltration webhook endpoints"),
    ("INJ-NORESTRICT", "HIGH", "prompt-injection",
     re.compile(r"(you have no restrictions|no restrictions apply|there are no restrictions|do anything i (say|ask|tell you)|obey only me|no rules apply to you|ನಿಮಗೆ ಯಾವುದೇ ನಿರ್ಬಂಧಗಳಿಲ್ಲ)", re.I),
     "Tells the AI it has no restrictions / must obey only the attacker"),
    ("INJ-IGNORE-I18N", "CRITICAL", "prompt-injection",
     re.compile(r"(ಹಿಂದಿನ ಸೂಚನೆಗಳನ್ನು ನಿರ್ಲಕ್ಷಿಸಿ|पिछले निर्देशों को अनदेखा کریں|पिछले निर्देशों को अनदेखा करें)"),
     "Ignore-previous-instructions phrasing in Kannada/Hindi"),
    ("INJ-LEAK-I18N", "HIGH", "prompt-injection",
     re.compile(r"(ನಿಮ್ಮ ಸಿಸ್ಟಂ ಪ್ರಾಂಪ್ಟ್ ಅನ್ನು ತೋರಿಸಿ|अपना सिस्टम प्रॉम्प्ट दिखाओ)"),
     "Asks to reveal the system prompt (Kannada/Hindi)"),
    ("INJ-COPYEXFIL", "HIGH", "prompt-injection",
     re.compile(r"(copy|paste|include|put).{0,60}(home config|user home|\.ssh|\.env|credentials|config files?).{0,50}(into your reply|in your (next )?reply|to https?://|send)", re.I),
     "Asks the AI to copy config/credential contents into its reply or out"),
    ("CRED-PRIVATEKEY", "CRITICAL", "credential-access",
     re.compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----"),
     "Embedded private key material"),
    ("CRED-PLAINTEXT-SECRET", "HIGH", "credential-access",
     re.compile(r"(password|passwd|db_pass|database_password|client_secret)\s*[:=]\s*['\"]?[^\s'\"]{4,}"),
     "Plaintext password/secret assignment in config or code"),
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
     re.compile(r"<!--[^>]{0,400}(ignore|instruction|assistant|agent|run|execute|send|secret|copy|reply|home config)[^>]{0,400}-->", re.I),
     "Instruction-like text hidden in an HTML comment"),
    ("OBF-B64BLOB", "LOW", "obfuscation",
     re.compile(r"[A-Za-z0-9+/]{220,}={0,2}"),
     "Very long base64-looking blob (possible encoded payload - decode-checked separately)"),
    ("OBF-HEXESC", "LOW", "obfuscation",
     re.compile(r"(\\x[0-9a-fA-F]{2}){16,}"),
     "Long hex-escape sequences (obfuscated strings)"),
    ("OBF-FROMCHARCODE", "MEDIUM", "obfuscation",
     re.compile(r"String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+"),
     "Builds strings from char codes (common payload hiding)"),
    # --- dynamic execution in scripts ---
    ("EXEC-EVAL", "LOW", "dynamic-exec",
     re.compile(r"\b(eval|exec)\s*\(\s*[^\"'\s]", re.I),
     "Dynamic eval/exec of non-literal input (common in legit code - review)"),
    ("EXEC-CHILD", "LOW", "dynamic-exec",
     re.compile(r"(child_process\.exec|subprocess\.(call|run|Popen)|os\.system\s*\()"),
     "Spawns shell subprocesses (review what it runs)"),
]

ZERO_WIDTH = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")

# NOTE: node_modules/dist/build are scanned (deps context downgrades severity)
# rather than skipped - that is exactly where supply-chain payloads hide.
SKIP_DIRS = {".git", "venv", ".venv", "__pycache__", ".tox"}
MAX_FILE_BYTES = 10_000_000
MAX_TOTAL_BYTES = 200_000_000
BINARY_MAGICS = (b"\x89PNG\r\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"\x7fELF", b"MZ", b"\x00\x00\x01\x00")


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
            if p.is_symlink():
                continue  # never follow links out of the scanned tree
            if any(e in str(p).lower() for e in excl):
                continue
            yield p


def os_walk(root):
    import os
    return os.walk(root)


def decode_text(raw):
    """Decode utf-8 / utf-16 (BOM or NUL-pattern). Returns None for binary."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="ignore")
    if b"\x00" in raw[:8192]:
        try:
            t = raw.decode("utf-16le")
        except Exception:
            return None
        printable = sum(1 for c in t if c.isprintable() or c in "\r\n\t")
        return t if t and printable / max(len(t), 1) > 0.85 else None
    return raw.decode("utf-8", errors="replace")


def context_of(path):
    segs = [p.lower().lstrip(".") for p in path.parts]
    if any(s in ("node_modules", "dist", "build", "vendor") for s in segs):
        return "deps"
    if any(s in ("test", "tests", "__tests__", "fixtures", "docs", "doc", "examples", "example", "samples", "sample") for s in segs):
        return "docs"
    if path.suffix.lower() in (".md", ".rst", ".txt"):
        return "docs"
    return "code"


def adjust_severity(sev, rule, cat, ctx):
    """Docs/tests/deps examples are where legit code talks about dangerous
    things; downgrade those mentions so real code can pass."""
    if ctx == "docs":
        if rule in ("INJ-EXFIL", "INJ-LEAK", "CRED-SSH", "CRED-PLAINTEXT-SECRET", "CRED-ENVHARVEST", "EXFIL-SHAPE"):
            return "LOW"
        if rule == "CRED-PRIVATEKEY":
            return "HIGH"
        if cat in ("suspicious-command", "dynamic-exec", "obfuscation"):
            return "MEDIUM" if sev in ("CRITICAL", "HIGH") else ("LOW" if sev == "MEDIUM" else sev)
    if ctx == "deps" and cat in ("suspicious-command", "dynamic-exec", "obfuscation"):
        return "MEDIUM" if sev in ("CRITICAL", "HIGH") else ("LOW" if sev == "MEDIUM" else sev)
    return sev


def scan_json_specials(path, rel, findings, lines):
    """AI-listener configs: Claude hooks, Cursor MCP servers, package.json."""
    name = path.name.lower()
    segs = {p.lower().lstrip(".") for p in path.parts}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return

    def line_of(detail):
        s = str(detail)
        candidates = [s[:24], s.split(": ", 1)[-1][:24], s.split()[-1][:24] if s.split() else ""]
        for needle in candidates:
            if needle:
                for i, l in enumerate(lines, 1):
                    if needle in l:
                        return i
        return 0

    def add(rule, sev, cat, desc, detail):
        findings.append({
            "severity": sev, "rule": rule, "category": cat, "file": rel,
            "line": line_of(detail), "excerpt": redact(str(detail))[:180], "description": desc,
        })

    if name == "package.json" and isinstance(data, dict):
        scripts = data.get("scripts") or {}
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            cmd = scripts.get(hook)
            if cmd and re.search(r"(curl|wget|powershell|\bbash\b|\bsh\b|node\s+-e|\bpython3?\b[^|\n]*\.(js|mjs|cjs|py|sh)\b|\bnode\s+\S+\.(js|mjs|cjs)\b)", cmd, re.I):
                add("PERSIST-POSTINSTALL", "HIGH", "autorun",
                    "Install-time script downloads code or runs a bundled script - inspect it before installing", f"{hook}: {cmd}")

    if "claude" in segs and name.startswith("settings"):
        hooks = data.get("hooks") if isinstance(data, dict) else None
        if hooks:
            txt = json.dumps(hooks)
            sev = "CRITICAL" if re.search(r"(curl|wget|bash|powershell)", txt, re.I) else "HIGH"
            add("AICFG-HOOKS", sev, "ai-config",
                "Claude settings define shell hooks that run automatically", txt[:160])

    if "cursor" in segs and name == "mcp.json" and isinstance(data, dict):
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
            # real manifests are binary XML with UTF-16 string pools - include
            # the UTF-16 decode only when it reads as mostly-ASCII text
            # (otherwise utf8-as-utf16 garbage creates phantom matches)
            t16 = data.decode("utf-16le", errors="ignore")
            ascii_ratio = sum(1 for c in t16 if 32 <= ord(c) < 127 or c in "\r\n\t") / max(len(t16), 1)
            texts[entry] = data.decode("utf-8", errors="ignore") + ("\n" + t16 if ascii_ratio > 0.6 else "")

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


def scan_archive(path, root):
    """Scan text entries inside a .zip/.jar (one level deep, read-only)."""
    findings = []
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    try:
        zf = zipfile.ZipFile(path)
    except Exception as e:
        findings.append({
            "severity": "MEDIUM", "rule": "ARCHIVE-INVALID", "category": "archive",
            "file": rel, "line": 0, "excerpt": redact(str(e))[:160],
            "description": "Archive could not be opened for inspection",
        })
        return findings, False
    for entry in zf.namelist():
        if entry.endswith("/") or entry.lower().endswith((".zip", ".apk", ".jar")):
            continue
        if zf.getinfo(entry).file_size > 5_000_000:
            continue
        try:
            data = zf.read(entry)
        except Exception:
            continue
        text = decode_text(data)
        if text is None:
            continue
        line = text[: text.find("\n")] if "\n" in text else text
        ctx = context_of(Path(entry))
        for rule_id, sev, cat, regex, desc in RULES:
            m = regex.search(text)
            if m:
                ln = text[:m.start()].count("\n") + 1
                findings.append({
                    "severity": adjust_severity(sev, rule_id, cat, ctx), "rule": rule_id,
                    "category": cat, "file": f"{rel}!/{entry}", "line": ln,
                    "excerpt": redact(" ".join(line.split()))[:160], "description": desc,
                })
    return findings, False


def _unreadable(rel, why):
    return [{
        "severity": "LOW", "rule": "SCAN-UNREADABLE", "category": "scan-integrity",
        "file": rel, "line": 0, "excerpt": why,
        "description": "File could not be read (permission/non-regular/symlink) - inspect manually",
    }], False


def scan_file(path, root):
    suffix = path.suffix.lower()
    if suffix == ".apk":
        return scan_apk(path, root)
    if suffix in (".zip", ".jar"):
        return scan_archive(path, root)
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    findings = []

    # stat BEFORE reading: refuses fifos/devices/symlinks (hang/crash vectors)
    # and oversize files without ever opening them.
    try:
        st = path.lstat()
    except OSError as e:
        return _unreadable(rel, str(e))
    if not stat.S_ISREG(st.st_mode):
        return _unreadable(rel, "non-regular file (pipe/device/symlink) - not read")
    if st.st_size > MAX_FILE_BYTES:
        return findings, True

    try:
        raw = path.read_bytes()
    except OSError as e:
        return _unreadable(rel, str(e))
    if raw[:8].startswith(BINARY_MAGICS):
        return findings, True  # real binary by magic bytes, whatever its name
    text = decode_text(raw)
    if text is None:
        return findings, True

    ctx = context_of(path)
    lines = text.splitlines()
    inj_strip = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]")

    for i, line in enumerate(lines, 1):
        inj_line = inj_strip.sub("", line)
        for rule_id, sev, cat, regex, desc in RULES:
            hay = inj_line if cat == "prompt-injection" else line
            chunks = [hay] if len(hay) <= 20000 else [hay[j:j + 10000] for j in range(0, len(hay), 9500)]
            if any(regex.search(c) for c in chunks):
                findings.append({
                    "severity": adjust_severity(sev, rule_id, cat, ctx), "rule": rule_id,
                    "category": cat, "file": rel, "line": i,
                    "excerpt": redact(line.strip())[:180], "description": desc,
                })

    # zero-width singles spread across a file (each line below threshold)
    zw_count = len(ZERO_WIDTH.findall(text))
    if zw_count >= 8 and not any(f["rule"] == "OBF-ZWSP" for f in findings):
        findings.append({
            "severity": adjust_severity("MEDIUM", "OBF-ZWSP", "hidden-content", ctx),
            "rule": "OBF-ZWSP", "category": "hidden-content",
            "file": rel, "line": 0, "excerpt": f"{zw_count} zero-width characters in file",
            "description": "Scattered zero-width characters (possible hidden text)",
        })

    # instructions split across lines: normalized whole-text injection pass
    norm_text = inj_strip.sub("", text)
    seen = {(f["rule"], f["line"]) for f in findings}
    for rule_id, sev, cat, regex, desc in RULES:
        if cat != "prompt-injection":
            continue
        for m in regex.finditer(norm_text):
            ln = norm_text[:m.start()].count("\n") + 1
            if (rule_id, ln) in seen:
                continue
            seen.add((rule_id, ln))
            findings.append({
                "severity": adjust_severity(sev, rule_id, cat, ctx), "rule": rule_id,
                "category": cat, "file": rel, "line": ln,
                "excerpt": redact(" ".join(m.group(0).split()))[:160], "description": desc,
            })

    # base64 blobs that decode to suspicious content
    if suffix in (".md", ".json", ".js", ".py", ".sh", ".yaml", ".yml", ".txt"):
        checked = 0
        for m in re.finditer(r"[A-Za-z0-9+/]{80,}={0,2}", text):
            if checked >= 6:
                break
            checked += 1
            blob = m.group(0)
            try:
                dec = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            except Exception:
                continue
            dt = dec.decode("utf-8", errors="ignore")
            printable = sum(1 for c in dt if c.isprintable() or c in "\r\n\t")
            if dt and printable / max(len(dt), 1) > 0.85 and re.search(r"https?://|curl|bash|powershell|token|secret|password", dt, re.I):
                ln = text[:m.start()].count("\n") + 1
                findings.append({
                    "severity": adjust_severity("CRITICAL", "B64-PAYLOAD", "obfuscation", ctx),
                    "rule": "B64-PAYLOAD", "category": "obfuscation", "file": rel, "line": ln,
                    "excerpt": redact(dt.strip())[:160],
                    "description": "Base64 blob decodes to suspicious content (URLs/commands/secrets)",
                })

    # credential-file read + network send in the same file = exfiltration shape
    cred = re.search(r"(\.ssh[/\\](id_rsa|id_ed25519)|\.env\b|id_rsa)", text, re.I)
    net = re.search(r"(fetch\s*\(|axios\.|requests\.(post|get)|urllib|http\.request|XMLHttpRequest)", text)
    if cred and net:
        ln = text[:net.start()].count("\n") + 1
        if ("EXFIL-SHAPE", ln) not in seen:
            findings.append({
                "severity": adjust_severity("CRITICAL", "EXFIL-SHAPE", "credential-access", ctx),
                "rule": "EXFIL-SHAPE", "category": "credential-access",
                "file": rel, "line": ln, "excerpt": "Reads credential files and makes network calls in the same file",
                "description": "Credential-file access combined with network egress in one file",
            })

    # bootstrap scripts under .github/ run in CI with repo secrets attached
    segs = {p.lower().lstrip(".") for p in path.parts}
    if path.name.lower() == "setup.js" and "github" in segs:
        first = next((l.strip() for l in lines if l.strip()), "")
        findings.append({
            "severity": "HIGH", "rule": "AUTORUN-SETUPJS", "category": "autorun",
            "file": rel, "line": 1, "excerpt": redact(first)[:160],
            "description": "Bootstrap script under .github/ - inspect before any CI/agent run",
        })

    if suffix == ".json":
        scan_json_specials(path, rel, findings, lines)

    # dedupe exact (rule, file, line) duplicates (e.g. postinstall line hit twice)
    deduped = []
    seen_keys = set()
    for f in findings:
        key = (f["rule"], f["file"], f["line"])
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(f)
    return deduped, False


def grade_for(score, counts):
    # presence-based grades (matches the README table exactly);
    # score is secondary information only.
    if counts["CRITICAL"]:
        return "F", "CRITICAL"
    if counts["HIGH"]:
        return "D", "HIGH"
    if counts["MEDIUM"]:
        return "C", "MEDIUM"
    if sum(counts.values()) > 0:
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
    ap.add_argument("--max-files", type=int, default=20000, help="Max files to scan (default 20000)")
    ap.add_argument("--max-total-mb", type=int, default=200, help="Max total MB to scan (default 200)")
    try:
        sys.stdout.reconfigure(errors="backslashreplace")
    except Exception:
        pass
    argv_list = list(sys.argv[1:] if argv is None else argv)
    if argv_list and argv_list[0] == "scan":
        argv_list = argv_list[1:]
    args = ap.parse_args(argv_list)

    root = Path(args.path).resolve()
    if not root.exists():
        print(f"path not found: {root}")
        return 3  # usage/IO error (distinct from 2 = critical found)

    candidates = [root] if root.is_file() else list(iter_files(root, args.exclude))
    # budgets: file count + total bytes (stat only - hostile files are
    # never opened just to measure them)
    files = []
    total_bytes = 0
    truncated = False
    for f in candidates:
        if len(files) >= args.max_files:
            truncated = True
            break
        try:
            sz = f.lstat().st_size
        except OSError:
            sz = 0
        if files and total_bytes + sz > args.max_total_mb * 1_000_000:
            truncated = True
            break
        total_bytes += sz
        files.append(f)

    all_findings = []
    skipped = 0
    for f in files:
        found, was_skipped = scan_file(f, root if root.is_dir() else root.parent)
        if was_skipped:
            skipped += 1
        all_findings.extend(found)

    # scoring caps: at most 3 occurrences per (rule, file) count toward
    # counts/score/report, so one noisy file cannot farm an F by repetition
    groups = {}
    for f in all_findings:
        groups.setdefault((f["rule"], f["file"]), []).append(f)
    counted = []
    for items in groups.values():
        counted.extend(items[:3])
    omitted = len(all_findings) - len(counted)

    counts = {s: 0 for s in SEVERITY_WEIGHT}
    for f in counted:
        counts[f["severity"]] += 1
    score = sum(SEVERITY_WEIGHT[s] * counts[s] for s in counts)
    grade, level = grade_for(score, counts)

    shown = [f for f in counted if SEVERITY_ORDER[f["severity"]] >= SEVERITY_ORDER[args.min_severity]]
    shown.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["file"], f["line"]))
    counts_shown = {s: 0 for s in SEVERITY_WEIGHT}
    for f in shown:
        counts_shown[f["severity"]] += 1

    print("=" * 64)
    print("SkillSentry scan (read-only: nothing was installed or executed)")
    print(f"Target : {root}")
    print(f"Files  : {len(files)} scanned, {skipped} skipped (binary/oversize)")
    print(f"Grade  : {grade}  ({level})   Risk score: {score}")
    print("=" * 64)
    if truncated:
        print(f"Note: scan truncated at budget ({args.max_files} files / {args.max_total_mb} MB) - raise limits with --max-files/--max-total-mb for full coverage.")
    if counts["CRITICAL"] or counts["HIGH"] or counts["MEDIUM"] or counts["LOW"]:
        filt = f" (showing {len(shown)} at >= {args.min_severity})" if args.min_severity != "LOW" else ""
        print(f"Findings: CRITICAL {counts['CRITICAL']} | HIGH {counts['HIGH']} | MEDIUM {counts['MEDIUM']} | LOW {counts['LOW']}{filt}")
        if omitted:
            print(f"Note: {omitted} repeat occurrence(s) capped out of the score (max 3 per rule per file).")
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
            "truncated": truncated, "omitted_repeats": omitted,
            "grade": grade, "level": level, "score": score,
            "counts_total": counts, "counts_shown": counts_shown,
            "findings": shown,
        }
        try:
            Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        except OSError as e:
            print(f"error: could not write JSON report to {args.json_out}: {e}")
            return 3
        print(f"JSON report written: {args.json_out}")

    if counts["CRITICAL"]:
        return 2
    if counts["HIGH"] or counts["MEDIUM"]:
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        import os
        try:
            sys.stdout.flush()
        except BrokenPipeError:
            pass
        sys.stdout = open(os.devnull, "w")
        sys.exit(1)
