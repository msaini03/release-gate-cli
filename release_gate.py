#!/usr/bin/env python3
"""Offline inspection of release evidence; no attestation or deployment authority."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 16 * 1024 * 1024
SHA = re.compile(r"^[0-9a-f]{64}$")
PLATFORMS = {"linux", "windows", "android", "ios", "web", "macos"}
class EvidenceError(ValueError):
    pass

def _require(ok, message):
    if not ok:
        raise EvidenceError(message)

def _exact(obj, keys, context):
    _require(type(obj) is dict and set(obj) == set(keys), f"{context}: unexpected/missing fields")
    return obj

def _number(v):
    return type(v) is int and v >= 0

def _digest(v):
    return type(v) is str and bool(SHA.fullmatch(v))

def _time(v):
    _require(type(v) is str, "timestamp must be ISO UTC")
    try:
        t = datetime.fromisoformat(v.replace("Z", "+00:00"))
        _require(t.tzinfo is not None and t.utcoffset() == timedelta(0), "timestamp must be UTC")
        return t
    except (TypeError, ValueError):
        raise EvidenceError("invalid UTC timestamp") from None

def read_file(root: Path, rel: str, cap=MAX_BYTES) -> bytes:
    _require(type(rel) is str and rel and "\\" not in rel, "invalid evidence path")
    p = Path(rel)
    _require(not p.is_absolute() and all(x not in (".", "..") for x in p.parts), "unsafe evidence path")
    root = root.resolve(strict=True)
    q = root
    for part in p.parts:
        q = q / part
        _require(not q.is_symlink(), "symlinks are not supported")
    _require(q.is_file() and q.resolve().is_relative_to(root), "missing or unsafe evidence file")
    _require(q.stat().st_size <= cap, "evidence file too large")
    data = q.read_bytes()
    _require(len(data) <= cap, "evidence file too large")
    return data

def _json(data):
    def pairs(items):
        out = {}
        for key, value in items:
            _require(key not in out, "duplicate JSON key")
            out[key] = value
        return out
    try:
        return json.loads(data, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(EvidenceError("invalid numeric constant")))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise EvidenceError("malformed JSON") from None

def inspect_release(root: Path, policy: dict, manifest: dict, now: datetime) -> dict:
    findings: list[str] = []
    checked = []
    try:
        _exact(policy, ("schema", "required_platforms", "max_age_hours", "minimum_tests", "deploy_url"), "policy")
        _require(policy["schema"] == 1, "policy schema unsupported")
        requested = policy["required_platforms"]
        _require(type(requested) is list and len(requested) > 0 and all(type(x) is str and x in PLATFORMS for x in requested) and len(set(requested)) == len(requested), "invalid platforms")
        age = policy["max_age_hours"]
        _require(_number(age) and 1 <= age <= 720, "invalid max age")
        _require(_number(policy["minimum_tests"]) and policy["minimum_tests"] > 0, "invalid minimum tests")
        url = policy["deploy_url"]
        _require(type(url) is str, "deployment URL must be HTTPS")
        parsed = urlsplit(url)
        _require(parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password and not parsed.fragment, "deployment URL must be HTTPS without credentials/fragment")
        _exact(manifest, ("schema", "artifact", "reports"), "manifest")
        _require(manifest["schema"] == 1, "manifest schema unsupported")
        a = _exact(manifest["artifact"], ("path", "sha256"), "artifact")
        _require(_digest(a["sha256"]), "invalid artifact digest")
        raw = read_file(root, a["path"], 128 * 1024 * 1024)
        _require(bool(raw), "artifact is empty")
        _require(hashlib.sha256(raw).hexdigest() == a["sha256"], "artifact digest mismatch")
        checked.append("artifact bytes and SHA-256")
        records = manifest["reports"]
        _require(type(records) is list and len(records) <= 30, "invalid reports")
        seen = set()
        for descriptor in records:
            try:
                _exact(descriptor, ("kind", "path", "sha256"), "report descriptor")
                kind = descriptor["kind"]
                _require(type(kind) is str and kind in {"test", "security", "deploy", "native"}, "unsupported report kind")
                _require(_digest(descriptor["sha256"]), "invalid report digest")
                data = read_file(root, descriptor["path"])
                _require(hashlib.sha256(data).hexdigest() == descriptor["sha256"], "report digest mismatch")
                rec = _json(data)
                fields = {"test": ("passed", "failed", "skipped"), "security": ("critical", "high", "scan_complete"),
                          "deploy": ("url", "http_status", "observed_digest"), "native": ("platform", "install_verified", "launch_verified")}
                _exact(rec, ("schema", "kind", "artifact_sha256", "observed_at") + fields[kind], kind)
                _require(rec["schema"] == 1 and rec["kind"] == kind, "report kind/schema mismatch")
                _require(rec["artifact_sha256"] == a["sha256"], "report is not bound to artifact")
                t = _time(rec["observed_at"])
                _require(now - timedelta(hours=age) <= t <= now, "stale or future report")
                key = kind
                if kind == "test":
                    _require(all(_number(rec[k]) for k in fields[kind]), "invalid test counts")
                    _require(rec["passed"] >= policy["minimum_tests"] and rec["failed"] == 0 and rec["skipped"] == 0, "test threshold not met")
                elif kind == "security":
                    _require(_number(rec["critical"]) and _number(rec["high"]) and rec["critical"] == 0 and rec["high"] == 0 and rec["scan_complete"] is True, "security evidence fails threshold")
                elif kind == "deploy":
                    _require(rec["url"] == url and type(rec["http_status"]) is int and rec["http_status"] == 200 and rec["observed_digest"] == a["sha256"], "deployment evidence mismatch")
                else:
                    _require(type(rec["platform"]) is str and rec["platform"] in requested, "unexpected native platform")
                    _require(rec["install_verified"] is True and rec["launch_verified"] is True, "native install/launch not verified")
                    key = "native:" + rec["platform"]
                _require(key not in seen, "duplicate report category")
                seen.add(key)
                checked.append(key + " report contents and SHA-256")
            except (EvidenceError, OSError, TypeError, ValueError) as err:
                findings.append(str(err))
        for key in sorted(({"test", "security", "deploy"} | {"native:"+p for p in requested}) - seen):
            if key not in seen:
                findings.append("missing valid evidence: " + key)
    except (EvidenceError, OSError, TypeError, ValueError) as err:
        findings.append(str(err))
    return {"decision": "HOLD" if findings else "LOCAL_EVIDENCE_PASS",
            "findings": findings, "verified_local_checks": checked,
            "limitation": "Report bytes and declared predicates checked; external issuer authenticity, scan execution, physical install, and live deployment were not independently observed."}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=Path("."))
    p.add_argument("--policy", required=True)
    p.add_argument("--manifest", required=True)
    p.add_argument("--now", help="Explicit UTC evaluation instant, useful for reproducible offline tests.")
    args = p.parse_args(argv)
    try:
        now = _time(args.now) if args.now else datetime.now(timezone.utc)
        result = inspect_release(args.root, _json(read_file(args.root, args.policy)), _json(read_file(args.root, args.manifest)), now)
    except (EvidenceError, OSError, ValueError, TypeError) as err:
        result = {"decision": "HOLD", "findings": [str(err)], "verified_local_checks": []}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["decision"] == "LOCAL_EVIDENCE_PASS" else 2

if __name__ == "__main__":
    sys.exit(main())
