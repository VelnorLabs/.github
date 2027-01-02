import base64
import hashlib
import json
import os
import subprocess
from pathlib import Path

import yaml

import pytest
import dispatch


@pytest.fixture
def packet(monkeypatch):
    for k in list(os.environ):
        if k.startswith("AWS_"):
            monkeypatch.delenv(k)
    env = dict(GITHUB_ACTOR="velnor-ai", GITHUB_TRIGGERING_ACTOR="velnor-ai",
               GITHUB_ACTIONS="true", GITHUB_RUN_ATTEMPT="1", GITHUB_REPOSITORY=dispatch.REPO,
               GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="workflow_dispatch",
               GITHUB_WORKFLOW_REF=dispatch.REPO+"/.github/workflows/production-infrastructure.yml@refs/heads/main",
               GITHUB_SHA="c"*40, GITHUB_WORKFLOW_SHA="c"*40, PRODUCTION_PIPELINES_ENABLED="true",
               AWS_REGION="us-east-1", PRODUCTION_ACCOUNT_ID="123456789012", PRODUCTION_BUNDLE_COMMIT="d"*40)
    stages = {s:[s] for s in ("infra-plan","infra-apply")}
    raw = json.dumps(dict(schema_version=1, controller_sha=env["GITHUB_SHA"],
        release=dict(components=dict(iac=dict(repository="VelnorLabs/velnor-iac")), stages=stages),
        targets=dict(account_id=env["PRODUCTION_ACCOUNT_ID"],region=env["AWS_REGION"],
                     projects={s:dict(component="iac") for s in stages}))).encode()
    env["REQUESTED_BUNDLE_SHA256"] = env["PRODUCTION_BUNDLE_SHA256"] = hashlib.sha256(raw).hexdigest()
    for k,v in env.items():
        monkeypatch.setenv(k,v)
    return {"status":"ahead"}, {"type":"file","encoding":"base64","content":base64.b64encode(raw).decode()}


@pytest.mark.parametrize("key,bad", [("GITHUB_ACTIONS","false"),("AWS_PROFILE","velnor-prod"),
    ("GITHUB_ACTOR","vsusheel"), ("GITHUB_TRIGGERING_ACTOR","someone"),
    ("AWS_ACCESS_KEY_ID","inherited"),("GITHUB_REPOSITORY","fork/.github"),("GITHUB_RUN_ATTEMPT","2"),
    ("GITHUB_WORKFLOW_REF","other"),("GITHUB_REF","refs/heads/other"),("GITHUB_EVENT_NAME","push"),
    ("GITHUB_WORKFLOW_SHA","a"*40),("PRODUCTION_PIPELINES_ENABLED","false"),
    ("REQUESTED_BUNDLE_SHA256","0"*64),("PRODUCTION_BUNDLE_COMMIT","main")])
def test_reject_before_private_reads(packet,monkeypatch,key,bad):
    monkeypatch.setenv(key,bad)
    with pytest.raises(ValueError):
        dispatch.private_inputs(lambda _:pytest.fail("unexpected read"),"infra-apply")


@pytest.mark.parametrize("case", ["valid","drift","branch","target","wrong-workflow"])
def test_private_inputs(packet,case,monkeypatch):
    ancestry,file=packet
    def read(path):
        return ancestry if "/compare/" in path else file
    if case=="valid":
        assert dispatch.private_inputs(read,"infra-plan")[1]["region"]=="us-east-1"
        return
    if case=="drift": file["content"]=base64.b64encode(b"{}").decode()
    if case=="branch": ancestry["status"]="diverged"
    if case=="target": monkeypatch.setenv("PRODUCTION_ACCOUNT_ID","987654321098")
    with pytest.raises(ValueError):
        dispatch.private_inputs(read,"release" if case=="wrong-workflow" else "infra-plan")


@pytest.mark.parametrize("operation", list(dispatch.WORKFLOWS))
@pytest.mark.parametrize("actor,trigger,allowed", [
    ("Velnor-ai", "velnor-ai", True),
    ("vsusheel", "vsusheel", False),
    ("velnor-ai", "someone", False),
    ("someone", "velnor-ai", False),
    ("", "", False),
])
def test_workflow_restricts_operator_before_protected_job(
        packet, monkeypatch, tmp_path, operation, actor, trigger, allowed):
    filename = dispatch.WORKFLOWS[operation]
    path = Path(__file__).resolve().parents[2] / ".github/workflows" / filename
    jobs = yaml.safe_load(path.read_text())["jobs"]
    assert jobs["execute"]["needs"] == "preview"
    assert jobs["execute"]["environment"] == "production"
    steps = jobs["preview"]["steps"]
    script, = [step["run"] for step in steps if "OPERATION" in step.get("env", {})]
    monkeypatch.setenv("GITHUB_ACTOR", actor)
    monkeypatch.setenv("GITHUB_TRIGGERING_ACTOR", trigger)
    monkeypatch.setenv("GITHUB_WORKFLOW_REF", f"{dispatch.REPO}/.github/workflows/{filename}@refs/heads/main")
    summary = tmp_path / "summary"
    result = subprocess.run(["bash", "-ec", script], capture_output=True, text=True, env={
        "OPERATION": operation, "GITHUB_STEP_SUMMARY": str(summary),
        "REQUESTED_BUNDLE_SHA256": os.environ["REQUESTED_BUNDLE_SHA256"],
        "GITHUB_ACTOR": actor, "GITHUB_TRIGGERING_ACTOR": trigger,
    })
    if allowed:
        assert result.returncode == 0 and summary.exists()
        dispatch.require_dispatch(operation)
    else:
        assert result.returncode != 0 and not summary.exists()
        with pytest.raises(ValueError, match="operator"):
            dispatch.require_dispatch(operation)
