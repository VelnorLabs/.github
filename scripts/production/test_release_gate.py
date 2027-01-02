import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
import release_gate as g
from pipeline import GateError

@pytest.fixture
def approval_api(monkeypatch):
    for name, value in {
        "GITHUB_REPOSITORY": "VelnorLabs/.github", "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_RUN_ID": "12", "GITHUB_ACTOR": "Velnor-ai", "GITHUB_TRIGGERING_ACTOR": "velnor-ai",
    }.items():
        monkeypatch.setenv(name, value)
    rule = {"type": "required_reviewers", "prevent_self_review": True,
            "reviewers": [{"type": "User", "reviewer": {"login": "vsusheel"}}]}
    environment = {"can_admins_bypass": False, "protection_rules": [rule, {"type": "branch_policy"}]}
    reviews = [{"state": "approved", "user": {"login": "vsusheel"},
                "environments": [{"name": "production"}]}]
    policy = json.loads((Path(__file__).resolve().parents[2] / "production/policy.json").read_text())

    def api(path):
        if path == "/repos/VelnorLabs/.github/environments/production":
            return environment
        assert path == "/repos/VelnorLabs/.github/actions/runs/12/approvals"
        return reviews

    return environment, reviews, policy, api


def test_approval(approval_api):
    _, _, policy, api = approval_api
    g.approval(api, policy)


@pytest.mark.parametrize("mutation", [
    "missing", "extra-user", "extra-team", "bypass", "missing-bypass", "self-review", "missing-self",
    "prior-reviewer", "wrong-user", "rejected", "wrong-environment", "rerun", "absent", "other-trigger",
    "same-actor", "swapped-policy", "mixed", "duplicate-rule",
])
def test_fail_closed(approval_api, monkeypatch, mutation):
    env, reviews, policy, api = approval_api
    rule = env["protection_rules"][0]
    if mutation == "missing":
        env["protection_rules"] = []
    elif mutation in ("extra-user", "extra-team"):
        rule["reviewers"].append({"type": mutation[6:].title(), "reviewer": {"login": "someone"}})
    elif mutation == "bypass":
        env["can_admins_bypass"] = True
    elif mutation == "missing-bypass":
        del env["can_admins_bypass"]
    elif mutation == "self-review":
        rule["prevent_self_review"] = False
    elif mutation == "missing-self":
        del rule["prevent_self_review"]
    elif mutation == "prior-reviewer":
        rule["reviewers"][0]["reviewer"]["login"] = "velnor-ai"
    elif mutation == "wrong-user":
        reviews[0]["user"]["login"] = "velnor-ai"
    elif mutation == "rejected":
        reviews[0]["state"] = "rejected"
    elif mutation == "wrong-environment":
        reviews[0]["environments"] = [{"name": "development"}]
    elif mutation == "rerun":
        monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    elif mutation == "absent":
        reviews.clear()
    elif mutation == "other-trigger":
        monkeypatch.setenv("GITHUB_TRIGGERING_ACTOR", "someone")
    elif mutation == "same-actor":
        monkeypatch.setenv("GITHUB_ACTOR", "vsusheel")
        monkeypatch.setenv("GITHUB_TRIGGERING_ACTOR", "vsusheel")
    elif mutation == "swapped-policy":
        policy.update(production_operator="vsusheel", production_approver="velnor-ai")
    elif mutation == "mixed":
        reviews.append(dict(reviews[0], user={"login": "someone"}))
    elif mutation == "duplicate-rule":
        env["protection_rules"].append(rule)
    with pytest.raises(GateError):
        g.approval(api, policy)


@pytest.mark.parametrize('mutation',[None,'mutable','sha','checksum','artifact'])
def test_version_identity(mutation, monkeypatch):
    monkeypatch.setattr(g, "verify_reviewed_evidence", lambda *args: None)
    lock={'repository':'VelnorLabs/velnor-web','version':'1.0.0','source_sha':'a'*40,'artifacts':[], 'validation_runs':[{'run_id':1,'workflow':'ci'}], 'development':{'validated':True}}
    c={**lock,'ci_run_id':1,'ci_workflow':'ci','release_lock_sha256':hashlib.sha256(json.dumps(lock,sort_keys=True,separators=(',',':')).encode()).hexdigest()}
    published={'immutable':True,'body':'```json\n'+json.dumps(lock)+'\n```'}
    ref={'object':{'type':'commit','sha':'a'*40}}
    if mutation=='mutable': published['immutable']=False
    if mutation=='sha': ref['object']['sha']='b'*40
    if mutation=='checksum': c['release_lock_sha256']='b'*64
    if mutation=='artifact': c['artifacts']=[{'kind':'ecr'}]
    api=lambda path: published if '/releases/' in path else ref
    if mutation:
        with pytest.raises(GateError): g.versions(api,{'components':{'web':c}})
    else: g.versions(api,{'components':{'web':c}})


def test_missing_release_pr_rejected():
    with pytest.raises(GateError, match='PR reference'):
        g.verify_reviewed_evidence(lambda p: {}, {'body':''}, {'repository':'VelnorLabs/velnor-web'})


def image_proof(container):
    return dict(kind='ecr', digest='sha256:' + 'a' * 64, container=container,
                payload='synthetic', signature='synthetic')


def test_lambda_supplement_requires_unique_exact_binding():
    entry = 'lambda-example'
    package = dict(bindings=[entry], sha256='a' * 64)
    evidence = dict(kind='s3', sha256=package['sha256'], bucket='<private>', key='object', version_id='v1')
    lock = dict(repository='VelnorLabs/velnor-example', development=dict(lambda_packages=[package]))
    g.verify_supplement(lock, entry, 'backend', evidence)
    for packages in ([], [package, package], [dict(package, bindings=['lambda-other'])],
                     [dict(package, sha256='b' * 64)], [dict(bindings=[entry])]):
        lock['development']['lambda_packages'] = packages
        with pytest.raises(GateError):
            g.verify_supplement(lock, entry, 'backend', evidence)


def test_collector_pin_cannot_authorize_another_container_or_operation():
    evidence = image_proof('adot-collector')
    pin = dict(kind='image', bindings=['example'], uri='example/collector@' + evidence['digest'])
    lock = dict(repository='VelnorLabs/velnor-example', development=dict(image_pins=[pin]))
    g.verify_supplement(lock, 'example', 'backend', evidence)
    for entry, proof in [('other', evidence), ('example', dict(evidence, container='application')),
                         ('example', dict(evidence, digest='sha256:' + 'b' * 64))]:
        with pytest.raises(GateError):
            g.verify_supplement(lock, entry, 'backend', proof)


@pytest.mark.parametrize('entry', ['migration-check', 'migrate'])
def test_migration_requires_one_manifest_digest_not_archive_hash(entry):
    evidence = image_proof('migration')
    archive = 'b' * 64
    sentence = (f'The Linux amd64 migration task in GitHub artifact 1 has archive SHA-256 {archive} '
                f'and embedded OCI manifest digest {evidence["digest"]}.')
    lock = dict(repository='VelnorLabs/velnor-plane-api', development={}, change_summary=sentence)
    g.verify_supplement(lock, entry, entry, evidence)
    for candidate, stage, proof in [
        (lock, entry, dict(evidence, digest='sha256:' + archive)),
        (lock, 'backend', evidence),
        (dict(lock, repository='VelnorLabs/velnor-other'), entry, evidence),
        (dict(lock, change_summary=sentence + ' ' + sentence), entry, evidence),
        (dict(lock, change_summary=evidence['digest']), entry, evidence),
    ]:
        with pytest.raises(GateError):
            g.verify_supplement(candidate, entry, stage, proof)


def test_verifier_requires_matching_pin_and_package_manifest():
    evidence = image_proof('verifier')
    pin = dict(kind='image', bindings=['evals'], digest=evidence['digest'])
    package = dict(oci_manifest_digest=evidence['digest'])
    lock = dict(repository='VelnorLabs/velnor-evals',
                development=dict(image_pins=[pin], package_evidence=package))
    g.verify_supplement(lock, 'onboarding-verify', 'verify', evidence)
    for item, key in [(pin, 'digest'), (package, 'oci_manifest_digest')]:
        item[key] = 'sha256:' + 'b' * 64
        with pytest.raises(GateError):
            g.verify_supplement(lock, 'onboarding-verify', 'verify', evidence)
        item[key] = evidence['digest']


@pytest.mark.parametrize('entry', ['web', 'admin-web'])
def test_development_web_archive_cannot_supplement_production(entry):
    evidence = dict(kind='s3', sha256='a' * 64, bucket='<private>', key='object', version_id='v1')
    lock = dict(repository='VelnorLabs/velnor-' + entry, artifacts=[],
                development=dict(package_evidence=dict(environment='Development', file_sha256=evidence['sha256'])))
    with pytest.raises(GateError):
        g.verify_supplement(lock, entry, 'web', evidence)


def test_signed_payload_must_bind_the_exact_subject(monkeypatch):
    proof = image_proof('adot-collector')
    subject = {'critical': {'type': 'cosign container image signature',
                            'image': {'docker-manifest-digest': proof['digest']}}}
    payload = json.dumps(subject).encode()
    proof.update(payload=base64.b64encode(payload).decode(), signature=base64.b64encode(b'synthetic').decode())
    public_key = '-----BEGIN PUBLIC KEY-----\nplaceholder'
    calls = []

    def verifier(command, **kwargs):
        assert command[:4] == ['openssl', 'dgst', '-sha256', '-verify']
        assert g.Path(command[4]).read_text() == public_key
        assert g.Path(command[6]).read_bytes() == b'synthetic'
        assert kwargs['input'] == payload
        calls.append(True)
        return g.subprocess.CompletedProcess(command, len(calls) - 1)

    monkeypatch.setattr(g.subprocess, 'run', verifier)
    g.verify_signature(proof, public_key)
    with pytest.raises(GateError):
        g.verify_signature(proof, public_key)
    with pytest.raises(GateError):
        g.verify_signature(dict(proof, digest='sha256:' + 'b' * 64), public_key)
    with pytest.raises(GateError):
        g.verify_signature(proof, '')
    with pytest.raises(GateError):
        g.verify_signature(dict(proof, signature='!'), public_key)
    assert len(calls) == 2


def test_versions_reads_pins_from_reviewed_release_only(monkeypatch):
    entry = 'example'
    proof = image_proof('adot-collector')
    pin = dict(kind='image', bindings=[entry], uri='example/collector@' + proof['digest'])
    lock = dict(repository='VelnorLabs/velnor-example', version='1.0.0', source_sha='a' * 40, artifacts=[],
                validation_runs=[dict(run_id=1, workflow='ci')], development=dict(validated=True, image_pins=[pin]))
    canonical = json.dumps(lock, sort_keys=True, separators=(',', ':')).encode()
    published = dict(immutable=True, body='```json\n' + json.dumps(lock) + '\n```')
    component = dict(lock, ci_run_id=1, ci_workflow='ci', release_lock_sha256=hashlib.sha256(canonical).hexdigest())
    release = dict(components={entry: component}, supplementary_evidence={entry: proof})
    targets = dict(projects={entry: dict(stage='backend', component=entry)})
    checks = []

    def github(path):
        if '/releases/' in path:
            return published
        if '/git/ref/' in path:
            return dict(object=dict(type='commit', sha=lock['source_sha']))
        assert path.endswith('/environments/production/variables/PRODUCTION_IMAGE_VERIFY_KEY')
        return {'value': 'independent fixture'}

    monkeypatch.setattr(g, 'verify_reviewed_evidence', lambda *args: checks.append('review'))
    monkeypatch.setattr(g, 'verify_signature', lambda proof, key: checks.append(key))
    g.versions(github, release, targets=targets)
    assert checks == ['review', 'independent fixture']
    forged = 'sha256:' + 'f' * 64
    component['development'] = dict(image_pins=[dict(pin, uri='example/collector@' + forged)])
    for replacement in ({}, {entry: dict(proof, digest=forged)}, {'other': proof}):
        with pytest.raises(GateError):
            g.versions(github, dict(release, supplementary_evidence=replacement), targets=targets)
    assert checks.count('independent fixture') == 1
