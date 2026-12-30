import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from release_gate import inspect_release

NOW = datetime(2026,1,2,12,tzinfo=timezone.utc)
def hash_bytes(b): return hashlib.sha256(b).hexdigest()
def make_fixture(root):
    artifact=b"synthetic demonstration artifact\n"
    sha=hash_bytes(artifact)
    (root/"artifact.bin").write_bytes(artifact)
    policy={"schema":1,"required_platforms":["linux","android"],"max_age_hours":24,"minimum_tests":3,"deploy_url":"https://service.example/health"}
    manifest={"schema":1,"artifact":{"path":"artifact.bin","sha256":sha},"reports":[]}
    cases=[("test",{"passed":3,"failed":0,"skipped":0}),
           ("security",{"critical":0,"high":0,"scan_complete":True}),
           ("deploy",{"url":policy["deploy_url"],"http_status":200,"observed_digest":sha}),
           ("native",{"platform":"linux","install_verified":True,"launch_verified":True}),
           ("native",{"platform":"android","install_verified":True,"launch_verified":True})]
    for n,(kind,extra) in enumerate(cases):
        name=f"report{n}.json"
        record={"schema":1,"kind":kind,"artifact_sha256":sha,"observed_at":"2026-01-02T11:00:00Z",**extra}
        b=json.dumps(record).encode()
        (root/name).write_bytes(b)
        manifest["reports"].append({"kind":kind,"path":name,"sha256":hash_bytes(b)})
    return policy,manifest

class TestReleaseGate(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.policy,self.manifest=make_fixture(self.root)
    def decide(self):
        return inspect_release(self.root,self.policy,self.manifest,NOW)
    def assert_hold(self, text):
        r=self.decide();self.assertEqual(r["decision"],"HOLD")
        self.assertIn(text," ".join(r["findings"]))
    def alter(self,i,**changes):
        d=self.manifest["reports"][i];p=self.root/d["path"]
        value=json.loads(p.read_bytes());value.update(changes);raw=json.dumps(value).encode()
        p.write_bytes(raw);d["sha256"]=hash_bytes(raw)
    def test_pass(self):
        r=self.decide();self.assertEqual(r["decision"],"LOCAL_EVIDENCE_PASS")
        self.assertEqual(len(r["verified_local_checks"]),6)
        self.assertIn("not independently observed",r["limitation"])
    def test_missing(self):
        self.manifest["reports"].pop();self.assert_hold("native:android")
    def test_stale(self):
        self.alter(0,observed_at="2026-01-01T11:59:59Z");self.assert_hold("stale")
    def test_future(self):
        self.alter(0,observed_at="2026-01-02T12:00:01Z");self.assert_hold("future")
    def test_wrong_binding(self):
        self.alter(0,artifact_sha256="0"*64);self.assert_hold("not bound")
    def test_wrong_artifact(self):
        (self.root/"artifact.bin").write_text("tampered");self.assert_hold("artifact digest")
    def test_tampered_report(self):
        (self.root/"report0.json").write_text("{}");self.assert_hold("report digest")
    def test_failed(self):
        self.alter(0,failed=1);self.assert_hold("threshold")
    def test_skipped(self):
        self.alter(0,skipped=1);self.assert_hold("threshold")
    def test_too_few_tests(self):
        self.alter(0,passed=2);self.assert_hold("threshold")
    def test_boolean_count(self):
        self.alter(0,passed=True);self.assert_hold("counts")
    def test_security_high(self):
        self.alter(1,high=1);self.assert_hold("security evidence")
    def test_security_incomplete(self):
        self.alter(1,scan_complete=False);self.assert_hold("security evidence")
    def test_deploy_status(self):
        self.alter(2,http_status=204);self.assert_hold("deployment evidence")
    def test_deploy_url(self):
        self.alter(2,url="https://other.example/health");self.assert_hold("deployment evidence")
    def test_native_no_launch(self):
        self.alter(4,launch_verified=False);self.assert_hold("native install/launch")
    def test_duplicate(self):
        self.manifest["reports"].append(self.manifest["reports"][0].copy());self.assert_hold("duplicate")
    def test_path_traversal(self):
        self.manifest["artifact"]["path"]="../artifact.bin";self.assert_hold("unsafe")
    def test_symlink(self):
        (self.root/"alias.bin").symlink_to(self.root/"artifact.bin")
        self.manifest["artifact"]["path"]="alias.bin";self.assert_hold("symlink")
    def test_unsupported_schema(self):
        self.manifest["schema"]=2;self.assert_hold("unsupported")
    def test_empty_platform(self):
        self.policy["required_platforms"]=[];self.assert_hold("platforms")
    def test_unexpected_claim(self):
        self.alter(0,verified=True);self.assert_hold("unexpected")
    def test_cli_exit_codes(self):
        cmd=[sys.executable,str(Path(__file__).resolve().parents[1]/"release_gate.py"),"--root",str(self.root),"--policy","policy.json","--manifest","manifest.json","--now","2026-01-02T12:00:00Z"]
        (self.root/"policy.json").write_text(json.dumps(self.policy))
        (self.root/"manifest.json").write_text(json.dumps(self.manifest))
        p=subprocess.run(cmd,capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(json.loads(p.stdout)["decision"],"LOCAL_EVIDENCE_PASS")
        self.manifest["reports"]=[]
        (self.root/"manifest.json").write_text(json.dumps(self.manifest))
        p=subprocess.run(cmd,capture_output=True,text=True)
        self.assertEqual(p.returncode,2);self.assertEqual(json.loads(p.stdout)["decision"],"HOLD")
