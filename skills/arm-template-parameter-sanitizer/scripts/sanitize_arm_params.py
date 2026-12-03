#!/usr/bin/env python3
"""Offline ARM/Bicep secret and insecure-default scanner. Stdlib, read-only."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SECRET_NAME_RE = re.compile(
    r"(password|passwd|pwd|secret|connectionstring|connstr|accesskey|"
    r"access_key|accountkey|apikey|api_key|api-key|privatekey|private_key|"
    r"clientsecret|client_secret|sharedkey|sastoken|sas_token|"
    r"accesstoken|access_token|refreshtoken|refresh_token|"
    r"storagekey|storage_key|credential)",
    re.I,
)
VALUE_CHECKS = [
    (re.compile(r"AccountKey\s*=\s*\S+", re.I), "storage account key in a connection string"),
    (re.compile(r"SharedAccessKey", re.I), "shared access key material"),
    (re.compile(r"(?:Password|Pwd)\s*=\s*\S+", re.I), "password in a connection string"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"), "private key PEM"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{8,}\."), "JWT-like token"),
]
ARM_PARAM_REF_RE = re.compile(r"parameters\(\s*['\"]([^'\"]+)['\"]\s*\)")
SKIP_DIRS = {".git", ".github", "__pycache__", "node_modules", ".azure"}
SCAN_SUFFIXES = {".json", ".bicep", ".bicepparam"}
BICEP_PARAM_RE = re.compile(r"^param\s+([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)\b(.*)$")
BICEP_VAR_RE = re.compile(r"^var\s+([A-Za-z_][A-Za-z0-9_]*)\b(.*)$")
PLACEHOLDERS = {"", "null", "changeme", "replace-me", "todo", "*", "n/a"}


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME_RE.search(name or ""))


def secret_reason(value) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    if v.startswith("[") and v.endswith("]"):
        return None
    for cre, reason in VALUE_CHECKS:
        if cre.search(value):
            return reason
    return None


def looks_hardcoded_secret(name: str, value) -> str | None:
    reason = secret_reason(value)
    if reason:
        return reason
    if is_secret_name(name) and isinstance(value, str) and value.strip():
        v = value.strip()
        if v.startswith("[") and v.endswith("]"):
            return None
        if v.lower() in PLACEHOLDERS:
            return None
        if len(v) >= 6:
            return "non-empty default or value on a secret-named parameter"
    return None


class Finding:
    def __init__(self, severity: str, path: str, message: str) -> None:
        self.severity = severity
        self.path = path
        self.message = message

    def line(self) -> str:
        return f"[{self.severity}] {self.path}: {self.message}"

    def as_dict(self) -> dict:
        return {"severity": self.severity, "path": self.path, "message": self.message}


def rel(root: Path, path: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def walk_files(paths: list[Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        if p.is_file() and p.suffix.lower() in SCAN_SUFFIXES:
            out.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in SCAN_SUFFIXES:
                    if not any(part in SKIP_DIRS for part in child.parts):
                        out.append(child)
    return out


def detect_json_kind(data, text: str) -> str:
    if not isinstance(data, dict):
        return "unknown"
    schema = str(data.get("$schema") or "")
    params = data.get("parameters")
    if "deploymentParameters" in schema or (
        isinstance(params, dict)
        and "resources" not in data
        and "contentVersion" in data
        and params
        and all(isinstance(v, dict) and ("value" in v or "reference" in v) for v in params.values())
    ):
        return "parameters"
    if "deploymentTemplate" in schema or isinstance(data.get("resources"), list):
        return "template"
    if isinstance(params, dict) and ("Microsoft." in text or "resources" in data):
        return "template"
    return "unknown"


def collect_arm_resources(resources, prefix=""):
    if not isinstance(resources, list):
        return
    for i, res in enumerate(resources):
        if not isinstance(res, dict):
            continue
        rtype = str(res.get("type") or "")
        name = str(res.get("name") or f"[{i}]")
        loc = f"{prefix}resources[{i}] ({rtype} {name})"
        props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
        yield rtype, name, props, loc
        yield from collect_arm_resources(res.get("resources"), prefix=loc + " / ")


def _get(d, *keys):
    cur = d
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return None
        cur = cur[k]
    return cur


def check_insecure_props(findings, path, rtype, props, loc) -> None:
    def flag(msg: str, severity: str = "WARN") -> None:
        findings.append(Finding(severity, path, f"{loc}: {msg}"))

    if "storageAccounts" in rtype:
        if _get(props, "allowBlobPublicAccess") is True:
            flag("allowBlobPublicAccess is true")
        if _get(props, "supportsHttpsTrafficOnly") is False:
            flag("supportsHttpsTrafficOnly is false", "BLOCKER")
        tls = _get(props, "minimumTlsVersion") or _get(props, "minTlsVersion")
        if isinstance(tls, str) and tls.upper().replace(".", "") in {"TLS10", "TLS1_0", "TLS11", "TLS1_1"}:
            flag(f"minimumTlsVersion is {tls} (use TLS1_2 or later)")
        if str(_get(props, "publicNetworkAccess") or "") == "Enabled":
            flag("publicNetworkAccess is Enabled")
        if str(_get(props, "networkAcls", "defaultAction") or "") == "Allow":
            flag("networkAcls.defaultAction is Allow")
        if _get(props, "allowSharedKeyAccess") is True:
            flag("allowSharedKeyAccess is true")
    if rtype.endswith("/vaults") or ("vaults" in rtype and "keyvault" in rtype.lower() or "keyVaults" in rtype):
        if _get(props, "enableSoftDelete") is False:
            flag("enableSoftDelete is false")
        if str(_get(props, "publicNetworkAccess") or "") == "Enabled":
            flag("Key Vault publicNetworkAccess is Enabled")
        tlsv = _get(props, "minimumTlsVersion")
        if isinstance(tlsv, str) and ("1.0" in tlsv or "1.1" in tlsv):
            flag(f"Key Vault minimumTlsVersion is {tlsv}")
    if "sql" in rtype.lower() and rtype.endswith("/servers"):
        if str(_get(props, "publicNetworkAccess") or "") in {"Enabled", "enabled"}:
            flag("SQL publicNetworkAccess is Enabled")
        mtv = _get(props, "minimalTlsVersion")
        if str(mtv or "") in {"1.0", "1.1", "TLS1_0", "TLS1_1"}:
            flag(f"SQL minimalTlsVersion is {mtv}")
    if _get(props, "encryption", "enabled") is False:
        flag("encryption.enabled is false", "BLOCKER")
    if str(_get(props, "sslEnforcement") or "") in {"Disabled", "disabled"}:
        flag("sslEnforcement is Disabled", "BLOCKER")
    rules = _get(props, "securityRules")
    if isinstance(rules, list):
        for ri, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            rp = rule.get("properties") if isinstance(rule.get("properties"), dict) else rule
            if str(rp.get("access") or "").lower() != "allow":
                continue
            if str(rp.get("direction") or "").lower() != "inbound":
                continue
            src = str(rp.get("sourceAddressPrefix") or rp.get("sourceAddressPrefixes") or "")
            dest_port = str(rp.get("destinationPortRange") or rp.get("destinationPortRanges") or "")
            open_src = "*" in src or "0.0.0.0/0" in src or "Internet" in src
            risky = dest_port in {"*", "22", "3389"} or any(p in dest_port for p in ("22", "3389", "*"))
            if open_src and risky:
                flag(
                    f"NSG rule {rule.get('name', ri)!r} allows inbound from {src or 'open source'} to port {dest_port}",
                    "BLOCKER",
                )
    cors = _get(props, "cors", "corsRules") or _get(props, "corsRules")
    if isinstance(cors, list):
        for rule in cors:
            if isinstance(rule, dict) and (rule.get("allowedOrigins") == ["*"] or "*" in (rule.get("allowedOrigins") or [])):
                flag("CORS allowedOrigins includes *")


def _walk_secret_props(findings, path, obj, trail) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _walk_secret_props(findings, path, v, f"{trail}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _walk_secret_props(findings, path, v, f"{trail}[{i}]")
    elif isinstance(obj, str):
        reason = secret_reason(obj) or (
            looks_hardcoded_secret(trail.rsplit(".", 1)[-1], obj) if is_secret_name(trail.rsplit(".", 1)[-1]) else None
        )
        if reason:
            findings.append(Finding("BLOCKER", path, f"{trail}: {reason}"))


def scan_template(findings, path: str, data: dict, text: str) -> None:
    params = data.get("parameters") if isinstance(data.get("parameters"), dict) else {}
    refs = set(ARM_PARAM_REF_RE.findall(text))
    for pname, pdef in params.items():
        if not isinstance(pdef, dict):
            continue
        ptype = str(pdef.get("type") or "")
        default = pdef.get("defaultValue", None)
        loc = f"parameter '{pname}'"
        if is_secret_name(pname) and ptype.lower() not in {"securestring", "secureobject"}:
            findings.append(Finding("BLOCKER", path, f"{loc}: type is {ptype or 'missing'} (use secureString or secureObject)"))
        if default is not None:
            if isinstance(default, str):
                reason = looks_hardcoded_secret(pname, default)
            elif is_secret_name(pname) and default not in (None, "", {}):
                reason = "hardcoded defaultValue on a secret-named parameter"
            else:
                reason = None
            if reason:
                findings.append(Finding("BLOCKER", path, f"{loc}: defaultValue {reason}"))
            elif is_secret_name(pname) and ptype.lower() in {"securestring", "secureobject"}:
                findings.append(Finding("BLOCKER", path, f"{loc}: secure parameter still has a defaultValue (do not store secrets in the template)"))
        if pname not in refs:
            findings.append(Finding("WARN", path, f"{loc}: never referenced via parameters()"))
    variables = data.get("variables") if isinstance(data.get("variables"), dict) else {}
    for vname, val in variables.items():
        if isinstance(val, str):
            reason = looks_hardcoded_secret(vname, val)
            if reason:
                findings.append(Finding("BLOCKER", path, f"variable '{vname}': {reason}"))
    outputs = data.get("outputs") if isinstance(data.get("outputs"), dict) else {}
    for oname in outputs:
        if is_secret_name(oname):
            findings.append(Finding("WARN", path, f"output '{oname}': name looks like a secret; outputs are visible in deployment history"))
    for rtype, name, props, loc in collect_arm_resources(data.get("resources") or []):
        check_insecure_props(findings, path, rtype, props, loc)
        _walk_secret_props(findings, path, props, loc + " properties")


def scan_parameters_file(findings, path: str, data: dict) -> None:
    params = data.get("parameters") if isinstance(data.get("parameters"), dict) else {}
    for pname, pdef in params.items():
        if not isinstance(pdef, dict) or "reference" in pdef:
            continue
        val = pdef.get("value")
        reason = looks_hardcoded_secret(pname, val) if isinstance(val, str) else None
        if reason:
            findings.append(Finding("BLOCKER", path, f"parameter '{pname}' value: {reason}"))
        elif is_secret_name(pname) and val not in (None, ""):
            findings.append(Finding("BLOCKER", path, f"parameter '{pname}': secret-named value is stored in a parameters file (use a Key Vault reference)"))


def _bicep_default(rest: str):
    rest = rest.strip()
    if not rest.startswith("="):
        return None
    rest = rest[1:].strip()
    m = re.match(r"'(?:\\'|[^'])*'", rest)
    if m:
        return m.group(0)[1:-1].replace("\\'", "'")
    m = re.match(r'"(?:\\"|[^"])*"', rest)
    if m:
        return json.loads(m.group(0))
    return None


def scan_bicep(findings, path: str, text: str) -> None:
    lines = text.splitlines()
    decorators: list[str] = []
    params = []
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped == "":
            if stripped == "":
                decorators = []
            continue
        if stripped.startswith("@"):
            decorators.append(stripped)
            continue
        m = BICEP_PARAM_RE.match(stripped)
        if m:
            name, typ, rest = m.group(1), m.group(2), m.group(3)
            secure = any(d.startswith("@secure") for d in decorators)
            default = _bicep_default(rest)
            params.append((name, i))
            loc = f"line {i} parameter '{name}'"
            if is_secret_name(name) and not secure:
                findings.append(Finding("BLOCKER", path, f"{loc}: secret-named param is missing @secure()"))
            if default is not None:
                reason = looks_hardcoded_secret(name, default)
                if reason:
                    findings.append(Finding("BLOCKER", path, f"{loc}: default {reason}"))
                elif is_secret_name(name) or secure:
                    findings.append(Finding("BLOCKER", path, f"{loc}: secure or secret-named parameter has a default value"))
            decorators = []
            continue
        m = BICEP_VAR_RE.match(stripped)
        if m:
            default = _bicep_default(m.group(2))
            if isinstance(default, str):
                reason = looks_hardcoded_secret(m.group(1), default)
                if reason:
                    findings.append(Finding("BLOCKER", path, f"line {i} variable '{m.group(1)}': {reason}"))
        checks = [
            (r"allowBlobPublicAccess\s*:\s*true\b", "WARN", "allowBlobPublicAccess is true"),
            (r"supportsHttpsTrafficOnly\s*:\s*false\b", "BLOCKER", "supportsHttpsTrafficOnly is false"),
            (r"minimumTlsVersion\s*:\s*['\"]TLS1_[01]['\"]", "WARN", "minimumTlsVersion is below TLS1_2"),
            (r"publicNetworkAccess\s*:\s*['\"]Enabled['\"]", "WARN", "publicNetworkAccess is Enabled"),
            (r"enableSoftDelete\s*:\s*false\b", "WARN", "enableSoftDelete is false"),
            (r"sslEnforcement\s*:\s*['\"]Disabled['\"]", "BLOCKER", "sslEnforcement is Disabled"),
            (r"allowedOrigins\s*:\s*\[\s*'[*]'\s*\]", "WARN", "CORS allowedOrigins includes *"),
        ]
        for cre, sev, msg in checks:
            if re.search(cre, stripped):
                findings.append(Finding(sev, path, f"line {i}: {msg}"))
        decorators = []
    for name, line_no in params:
        if len(re.findall(rf"\b{re.escape(name)}\b", text)) <= 1:
            findings.append(Finding("WARN", path, f"line {line_no} parameter '{name}': never referenced after declaration"))


def scan_bicepparam(findings, path: str, text: str) -> None:
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"param\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line.strip())
        if not m:
            continue
        name, rest = m.group(1), m.group(2).strip()
        value = _bicep_default("= " + rest) if rest[:1] in {"'", '"'} else None
        if isinstance(value, str):
            reason = looks_hardcoded_secret(name, value)
            if reason:
                findings.append(Finding("BLOCKER", path, f"line {i} param '{name}': {reason}"))
        elif is_secret_name(name) and rest and rest != "null" and "getSecret" not in rest:
            findings.append(Finding("BLOCKER", path, f"line {i} param '{name}': secret-named value is assigned in a bicepparam file"))


def scan_path(findings, root: Path, path: Path) -> None:
    loc = rel(root, path)
    suffix = path.suffix.lower()
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        findings.append(Finding("WARN", loc, f"could not read file: {exc}"))
        return
    if suffix == ".bicep":
        scan_bicep(findings, loc, text)
        return
    if suffix == ".bicepparam":
        scan_bicepparam(findings, loc, text)
        return
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        findings.append(Finding("WARN", loc, f"not valid JSON ({exc.msg} at line {exc.lineno})"))
        return
    kind = detect_json_kind(data, text)
    if kind == "parameters":
        scan_parameters_file(findings, loc, data)
    elif kind == "template":
        scan_template(findings, loc, data, text)
    elif isinstance(data, dict) and "parameters" in data:
        params = data.get("parameters") or {}
        if isinstance(params, dict) and all(
            isinstance(v, dict) and ("value" in v or "reference" in v) for v in params.values() if isinstance(v, dict)
        ):
            scan_parameters_file(findings, loc, data)
        else:
            scan_template(findings, loc, data, text)
    else:
        findings.append(Finding("WARN", loc, "JSON is not an ARM template or parameters file; skipped checks"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan ARM/Bicep files for hardcoded secrets and insecure defaults.")
    parser.add_argument("paths", nargs="+", help="Files or directories to scan")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    roots = [Path(p) for p in args.paths]
    missing = [p for p in roots if not p.exists()]
    if missing:
        print("ERROR: path not found: " + ", ".join(str(p) for p in missing), file=sys.stderr)
        return 2
    files = walk_files(roots)
    if not files:
        print("ERROR: no .json, .bicep or .bicepparam files found", file=sys.stderr)
        return 2
    root = roots[0] if roots[0].is_dir() else roots[0].parent
    findings: list[Finding] = []
    for f in files:
        scan_path(findings, root, f)
    blockers = sum(1 for x in findings if x.severity == "BLOCKER")
    warns = sum(1 for x in findings if x.severity == "WARN")
    if args.format == "json":
        json.dump(
            {"files": [rel(root, f) for f in files], "blockers": blockers, "warnings": warns,
             "findings": [x.as_dict() for x in findings]},
            sys.stdout,
            indent=2,
        )
        sys.stdout.write("\n")
    else:
        for x in findings:
            print(x.line())
        print(f"Summary: {blockers} blocker(s), {warns} warning(s), {len(files)} file(s)")
    return 1 if blockers else 0


if __name__ == "__main__":
    sys.exit(main())
