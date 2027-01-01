import base64
import copy
import hashlib
import json
import pytest
import release_gate as g
from pipeline import GateError

@pytest.fixture
def approval_api(monkeypatch):
    monkeypatch.setenv('GITHUB_REPOSITORY','VelnorLabs/.github')
    monkeypatch.setenv('GITHUB_RUN_ATTEMPT','1')
    monkeypatch.setenv('GITHUB_RUN_ID','12')
    environment={'can_admins_bypass':False,'protection_rules':[{'type':'required_reviewers','reviewers':[{'type':'User','reviewer':{'login':'Velnor-ai'}}]}]}
    reviews=[{'state':'approved','user':{'login':'velnor-ai'},'environments':[{'name':'production'}]}]
    return environment,reviews

def test_approval(approval_api):
    env,reviews=approval_api
    g.approval(lambda path: reviews if path.endswith('/approvals') else env, {'production_approver':'Velnor-ai'})

@pytest.mark.parametrize('mutation', ['missing','bypass','wrong-user','rejected','wrong-environment','rerun'])
def test_fail_closed(approval_api,monkeypatch,mutation):
    env,reviews=approval_api
    if mutation=='missing': env['protection_rules']=[]
    if mutation=='bypass': env['can_admins_bypass']=True
    if mutation=='wrong-user': reviews[0]['user']['login']='someone'
    if mutation=='rejected': reviews[0]['state']='rejected'
    if mutation=='wrong-environment': reviews[0]['environments']=[{'name':'development'}]
    if mutation=='rerun': monkeypatch.setenv('GITHUB_RUN_ATTEMPT','2')
    with pytest.raises(GateError):
        g.approval(lambda path:reviews if path.endswith('/approvals') else env, {'production_approver':'Velnor-ai'})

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
