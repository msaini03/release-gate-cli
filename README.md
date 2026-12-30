# Release Gate CLI

**Make release decisions from explicit, fresh, artifact-bound evidence.** This zero-dependency offline Python utility checks a candidate file's SHA-256, expected report hashes, report schema, timestamps, declared test counts, critical/high security counts, declared deployment HTTP status + digest, and an install/launch report per required native platform.

> This is a local evidence-consistency gate, not an external attestation system. A manifest author can make false claims. Passing means the bytes and predicates in the supplied evidence matched, not that the CLI witnessed tests, a security scan, physical installation or a live service. Never use it as sole authorization to ship, expose data, or release payments.

## Run

Python 3.11+; no install, network, account, API key or service.

```sh
python -B -m unittest discover -s tests -v
python -B release_gate.py --root ./evidence --policy policy.json --manifest manifest.json
```

Exit code **0** = `LOCAL_EVIDENCE_PASS`; **2** = `HOLD`. Output is structured JSON with reasons and checked report categories. Use `--now 2026-01-02T12:00:00Z` only for an explicitly reproducible offline inspection, not to pass an old report as fresh.

## Evidence model (schema 1)

All evidence files must be beneath the chosen root, relative paths only, with no symlinks. Maximum artifact size 128 MiB; each report/manifest/policy 16 MiB. JSON rejects duplicate keys. Policy is a separate trusted file; do not let a candidate change its release thresholds.

```json
{
  "schema": 1,
  "required_platforms": ["linux", "android"],
  "max_age_hours": 24,
  "minimum_tests": 3,
  "deploy_url": "https://your-service.example/health"
}
```

Manifest:

```json
{
  "schema": 1,
  "artifact": {"path": "candidate.bin", "sha256": "<64 lowercase hex>"},
  "reports": [{"kind": "test", "path": "tests.json", "sha256": "<64 lowercase hex>"}]
}
```

The shown partial manifest intentionally **holds** until every mandatory report is present. Each report must have `schema: 1`, its `kind`, `artifact_sha256`, and `observed_at` (UTC), plus exactly:

| kind | additional fields | required predicates |
|---|---|---|
| test | passed, failed, skipped | passed ≥ policy minimum; failed = skipped = 0 |
| security | critical, high, scan_complete | zero critical/high; scan complete = true |
| deploy | url, http_status, observed_digest | policy URL, 200, artifact digest |
| native | platform, install_verified, launch_verified | each policy platform, both true |

Create these reports only from actual trusted test/device/scan/deploy results. No automatic approvals, credentials, signing, uploads, native packaging or outgoing requests are performed. Do not store real contact or confidential values in the reports.

## Reproduce synthetic pass/hold

The unit tests create fictional files, so they test validation mechanics without impersonating an external release. `test_cli_exit_codes` invokes the real CLI with a valid synthetic fixture and an intentionally incomplete manifest. The fixtures are demonstrations, not production deployment evidence.

## Further hardening

Use independently authenticated signed evidence and immutable build inputs in a controlled CI pipeline. Live HTTP probing, installer authenticity, signature validation, provenance, race-free hostile-filesystem snapshots and platform-specific verification remain out of scope.

MIT license.
