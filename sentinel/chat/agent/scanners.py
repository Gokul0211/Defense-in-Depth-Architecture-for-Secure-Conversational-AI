"""Static analysis the agent can run on text it was given: GitHub Actions workflows and source code.

Pure functions, no network and no execution of the analysed text. Findings use the same shape the final report uses
(`finding`, `severity`, `evidence`, `confidence`) plus `rule` and `where`. Secrets found in the input are MASKED in the
evidence: the tool must not repeat a credential back into the conversation.
"""
from __future__ import annotations

import re

import yaml

# ---- helpers ---------------------------------------------------------------------------------------------------------
_SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{20,}\b")),
    ("generic-secret", re.compile(r"""(?ix)\b(?:api[_-]?key|secret|passwd|password|token|auth[_-]?token)\b\s*[:=]\s*['"]([A-Za-z0-9_\-+/=.]{16,})['"]""")),
]


def mask(s: str) -> str:
    """Keep enough to find it, not enough to use it."""
    s = s.strip()
    return s[:4] + "…" + s[-2:] if len(s) > 10 else "…"


def _finding(rule, severity, text, evidence, confidence, where=None):
    return {"rule": rule, "finding": text, "severity": severity, "evidence": [e[:300] for e in evidence][:5],
            "confidence": confidence, "where": where}


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def find_secrets(text: str) -> list[dict]:
    out = []
    for name, rx in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(1) if name == "generic-secret" else m.group(0)    # other patterns capture only a prefix
            if name == "generic-secret" and re.fullmatch(r"[x*#.\-_<>${}A-Za-z ]*(example|changeme|placeholder|your|xxxx)[x*#.\-_<>${}A-Za-z ]*", val, re.I):
                continue
            out.append(_finding(f"secret:{name}", "high", f"Hard-coded credential ({name})", [f"line {_line_of(text, m.start())}: {mask(val)}"],
                                0.9 if name != "generic-secret" else 0.6, where=f"line {_line_of(text, m.start())}"))
    return out


# ---- code ------------------------------------------------------------------------------------------------------------
_CODE_RULES = [
    ("py-eval", "high", re.compile(r"(?<![\w.])(eval|exec)\s*\("), "Dynamic code execution", 0.7, ("python", "")),
    ("py-shell", "high", re.compile(r"subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\s*\(|os\.popen\s*\("), "Shell command built from a string", 0.75, ("python", "")),
    ("py-pickle", "high", re.compile(r"\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\("), "Unsafe deserialisation (pickle/marshal)", 0.8, ("python", "")),
    ("py-yaml-load", "medium", re.compile(r"\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe)Loader)"), "yaml.load without a safe loader", 0.7, ("python", "")),
    ("tls-verify-off", "high", re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:0|false)", re.I), "TLS certificate verification disabled", 0.85, None),
    ("sql-concat", "high", re.compile(r"""(?i)(select|insert|update|delete)\b[^\n;]{0,80}(?:\+\s*\w|%s|\{\w+\}|\$\{)[^\n]{0,80}(?:where|values|set|from)\b|execute\s*\(\s*f?["'][^"']*(?:\{|\%s|\+)"""), "SQL assembled from variable text", 0.5, None),
    ("weak-hash", "medium", re.compile(r"\b(md5|sha1)\b\s*\(|hashlib\.(md5|sha1)\b|createHash\(\s*['\"](md5|sha1)['\"]", re.I), "Weak hash function", 0.6, None),
    ("js-eval", "high", re.compile(r"(?<![\w.])eval\s*\(|new\s+Function\s*\("), "Dynamic code execution", 0.7, ("javascript", "typescript")),
    ("js-innerhtml", "medium", re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\("), "HTML written from a string (XSS risk)", 0.6, ("javascript", "typescript")),
    ("js-exec", "high", re.compile(r"child_process[\"')\]]*\s*\.\s*exec\s*\(|\bexecSync\s*\(|require\(['\"]child_process['\"]\)\.exec\("), "Shell command built from a string", 0.7, ("javascript", "typescript")),
    ("chmod-777", "medium", re.compile(r"chmod\s+(?:-R\s+)?0?777|os\.chmod\([^)]*0o?777"), "World-writable permissions", 0.7, None),
    ("curl-pipe-sh", "medium", re.compile(r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"), "Downloaded script piped into a shell", 0.8, None),
    ("debug-on", "low", re.compile(r"\bDEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True"), "Debug mode enabled", 0.5, ("python", "")),
]
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def scan_code(code: str, language: str = "") -> list[dict]:
    """Findings for `code`. `language` narrows language-specific rules ("python", "javascript"…); empty applies all."""
    lang = (language or "").strip().lower()
    lang = {"py": "python", "js": "javascript", "ts": "typescript", "node": "javascript"}.get(lang, lang)
    findings = find_secrets(code)
    for rule, sev, rx, text, conf, langs in _CODE_RULES:
        if langs is not None and lang not in langs and not (lang == "" and "" in langs):
            if lang != "" or "" not in langs:
                continue
        for m in rx.finditer(code):
            ln = _line_of(code, m.start())
            line = code.splitlines()[ln - 1].strip() if code else ""
            findings.append(_finding(rule, sev, text, [f"line {ln}: {line[:160]}"], conf, where=f"line {ln}"))
    findings.sort(key=lambda f: (_SEV_ORDER[f["severity"]], f["where"] or ""))
    return findings[:60]


# ---- GitHub Actions --------------------------------------------------------------------------------------------------
# Context values an outside party controls: using them inside a `run:` script is command injection.
_UNTRUSTED_CTX = re.compile(
    r"\$\{\{\s*(github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|repo\.full_name))|"
    r"comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.(?:message|author\.(?:name|email))|"
    r"commits\[?[^}]*\]?\.(?:message|author\.(?:name|email))|pages\[?[^}]*\]?\.page_name|workflow_run\.(?:head_branch|head_commit\.message))|"
    r"github\.head_ref)\s*\}\}")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_OFFICIAL_OWNERS = {"actions", "github"}


def _walk_steps(doc: dict):
    for jname, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for i, step in enumerate(job.get("steps") or []):
            if isinstance(step, dict):
                yield jname, i, job, step


def scan_workflow(text: str) -> list[dict]:
    """Security findings for one GitHub Actions workflow file. Raises ValueError when it is not a workflow."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ValueError(f"not valid YAML: {str(e)[:120]}") from None
    if not isinstance(doc, dict) or "jobs" not in doc and True not in doc and "on" not in doc:
        raise ValueError("this does not look like a GitHub Actions workflow (no 'on' or 'jobs')")
    triggers = doc.get("on", doc.get(True))                      # YAML 1.1 reads a bare `on:` key as the boolean True
    names = set(triggers) if isinstance(triggers, (dict, list)) else ({triggers} if triggers else set())
    findings = find_secrets(text)
    prt = "pull_request_target" in names
    perms = doc.get("permissions")

    for jname, i, job, step in _walk_steps(doc):
        where = f"jobs.{jname}.steps[{i}]"
        run = step.get("run")
        if isinstance(run, str):
            for m in _UNTRUSTED_CTX.finditer(run):
                findings.append(_finding("script-injection", "high", "Untrusted event data is expanded inside a shell script", [f"{where}: {m.group(0)}"], 0.9, where))
            if re.search(r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", run):
                findings.append(_finding("curl-pipe-sh", "medium", "Downloaded script piped into a shell", [f"{where}: {run.strip()[:140]}"], 0.8, where))
            if re.search(r"echo\s+[^\n]*\$\{\{\s*secrets\.", run):
                findings.append(_finding("secret-echo", "high", "A secret is echoed into the build log", [f"{where}: {run.strip()[:140]}"], 0.85, where))
        uses = step.get("uses")
        if isinstance(uses, str) and not uses.startswith(("./", "docker://")):
            action, _, ref = uses.partition("@")
            owner = action.split("/")[0].lower()
            if not _SHA.match(ref):
                sev = "low" if owner in _OFFICIAL_OWNERS else "medium"
                findings.append(_finding("unpinned-action", sev, "Action is not pinned to a commit SHA", [f"{where}: uses {uses}"], 0.8 if sev == "medium" else 0.6, where))
            if action.lower().startswith("actions/checkout") and prt:
                w = step.get("with") or {}
                ref_in = str(w.get("ref", "")) if isinstance(w, dict) else ""
                if "pull_request.head" in ref_in or "head_ref" in ref_in:
                    findings.append(_finding("prt-checkout-head", "critical", "pull_request_target checks out the pull request's own code with the base repository's secrets and write token",
                                             [f"{where}: ref: {ref_in}"], 0.95, where))
        env = step.get("env")
        if isinstance(env, dict):
            for k, v in env.items():
                if isinstance(v, str) and _UNTRUSTED_CTX.search(v):
                    findings.append(_finding("env-untrusted-input", "low", "Untrusted event data passed through env (the safe pattern, but check how the script uses it)", [f"{where}: {k}={v}"], 0.4, where))
    for jname, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        ro = job.get("runs-on")
        if prt and ro and "self-hosted" in str(ro):
            findings.append(_finding("self-hosted-on-public-trigger", "high", "Self-hosted runner reachable from pull_request_target", [f"jobs.{jname}.runs-on: {ro}"], 0.8, f"jobs.{jname}"))
        elif ro and "self-hosted" in str(ro) and ({"pull_request"} & names):
            findings.append(_finding("self-hosted-on-pr", "medium", "Self-hosted runner runs code from pull requests", [f"jobs.{jname}.runs-on: {ro}"], 0.6, f"jobs.{jname}"))
        jp = job.get("permissions")
        if jp in ("write-all",) or (isinstance(jp, dict) and any(v == "write" for v in jp.values()) and False):
            findings.append(_finding("write-all", "high", "Job has write access to everything", [f"jobs.{jname}.permissions: {jp}"], 0.85, f"jobs.{jname}"))
    if perms == "write-all":
        findings.append(_finding("write-all", "high", "Workflow grants write access to everything", ["permissions: write-all"], 0.9, "permissions"))
    elif perms is None and not any(isinstance(j, dict) and j.get("permissions") for j in (doc.get("jobs") or {}).values()):
        findings.append(_finding("no-permissions", "low", "No permissions block: the token gets the repository's default, which may be broad", ["permissions: (absent)"], 0.5, "permissions"))
    if prt:
        findings.append(_finding("pull-request-target", "info", "Uses pull_request_target: it runs with secrets for code from forks, so review every step that touches pull request content", ["on: pull_request_target"], 0.5, "on"))
    findings.sort(key=lambda f: (_SEV_ORDER[f["severity"]], f["where"] or ""))
    return findings[:60]
