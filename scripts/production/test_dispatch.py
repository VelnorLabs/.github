import base64
import hashlib
import json
import os

import pytest
import dispatch


@pytest.fixture
def packet(monkeypatch):
    for k in list(os.environ):
        if k.startswith("AWS_"):
            monkeypatch.delenv(k)
    env = dict(GITHUB_ACTIONS="true", GITHUB_RUN_ATTEMPT="1", GITHUB_REPOSITORY=dispatch.REPO,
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
