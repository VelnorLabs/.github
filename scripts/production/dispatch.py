"""Gate cloud execution on a protected GitHub dispatch and private, pinned inputs."""
import base64
import hashlib
import json
import os
import re

REPO = "VelnorLabs/.github"
SOURCE = "/repos/VelnorLabs/velnor-iac"
WORKFLOWS = {"infra-plan": "production-infrastructure.yml",
             "infra-apply": "production-infrastructure.yml",
             "release": "promote-to-production.yml"}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def require_dispatch(operation):
    env = os.environ
    check(operation in WORKFLOWS, "unsupported deployment operation")
    expected = f"{REPO}/.github/workflows/{WORKFLOWS[operation]}@refs/heads/main"
    check(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_REPOSITORY") == REPO
          and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
          and env.get("GITHUB_REF") == "refs/heads/main" and env.get("GITHUB_WORKFLOW_REF") == expected
          and env.get("GITHUB_RUN_ATTEMPT") == "1"
          and env.get("GITHUB_WORKFLOW_SHA") == env.get("GITHUB_SHA")
          and re.fullmatch("[0-9a-f]{40}", env.get("GITHUB_SHA", "")),
          "fresh deployment dispatch from the approved GitHub workflow required")
    check(env.get("GITHUB_ACTOR", "").lower() == "velnor-ai"
          and env.get("GITHUB_TRIGGERING_ACTOR", "").lower() == "velnor-ai",
          "only the designated operator may initiate production runs")
    check(env.get("PRODUCTION_PIPELINES_ENABLED") == "true", "Production disabled")
    check(not any(env.get(k) for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID",
              "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE",
              "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE")),
          "existing AWS credentials and profiles are forbidden")


def private_inputs(github, operation):
    require_dispatch(operation)
    ref = os.environ.get("PRODUCTION_BUNDLE_COMMIT", "")
    fingerprint = os.environ.get("PRODUCTION_BUNDLE_SHA256", "")
    check(re.fullmatch("[0-9a-f]{40}", ref) and re.fullmatch("[0-9a-f]{64}", fingerprint)
          and fingerprint == os.environ.get("REQUESTED_BUNDLE_SHA256"), "approved bundle pins required")
    check(github(f"{SOURCE}/compare/{ref}...main")["status"] in ("ahead", "identical"),
          "bundle must already be on IaC main")
    blob = github(f"{SOURCE}/contents/.production/promotion.json?ref={ref}")
    check(blob.get("type") == "file" and blob.get("encoding") == "base64", "private bundle required")
    raw = base64.b64decode(blob["content"])
    check(hashlib.sha256(raw).hexdigest() == fingerprint, "private bundle bytes changed")

    def unique(pairs):
        check(len(dict(pairs)) == len(pairs), "duplicate bundle key")
        return dict(pairs)

    packet = json.loads(raw, object_pairs_hook=unique)
    check(packet["schema_version"] == 1 and packet["controller_sha"] == os.environ["GITHUB_SHA"],
          "bundle is for another controller")
    release, targets = packet["release"], packet["targets"]
    check(targets["account_id"] == os.environ.get("PRODUCTION_ACCOUNT_ID") and
          targets["region"] == os.environ.get("AWS_REGION") == "us-east-1", "target mismatch")
    check(release["components"]["iac"]["repository"] == "VelnorLabs/velnor-iac",
          "wrong infrastructure repository")
    for stage in ("infra-plan", "infra-apply"):
        check(release["stages"][stage] == [stage] and targets["projects"][stage]["component"] == "iac",
              "both infrastructure operations require the locked IaC repository")
    # A valid subset must never silently become a full platform release.
    if operation == "release":
        from pathlib import Path
        template = json.loads((Path(__file__).resolve().parents[2] / "production/releases/candidate.json").read_text())
        for name, component in template["components"].items():
            check(release["components"].get(name, {}).get("repository") == component["repository"],
                  "incomplete platform source inventory")
        for stage, bindings in template["stages"].items():
            check(set(bindings) <= set(release["stages"][stage]), "incomplete platform project inventory")
        check(set(targets["projects"]) == {x for items in release["stages"].values() for x in items},
              "unaccounted project bindings")
    return release, targets
