"""Read-only repository-version and human-approval gates before any AWS access."""
import base64
import hashlib
import json
import os
import importlib.util
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import quote

from pipeline import require


def approval(github, policy):
    repo = os.environ.get('GITHUB_REPOSITORY')
    require(repo == 'VelnorLabs/.github', 'production approval must belong to central controller')
    require(os.environ.get('GITHUB_RUN_ATTEMPT') == '1', 'a fresh dispatch is required for production approval')
    actor = os.environ.get('GITHUB_ACTOR', '').lower()
    reviewer = policy.get('production_approver', '').lower()
    require(actor == policy.get('production_operator', '').lower() == 'velnor-ai'
            and os.environ.get('GITHUB_TRIGGERING_ACTOR', '').lower() == actor,
            'invalid production operator')
    require(reviewer == 'vsusheel' and reviewer != actor, 'independent production reviewer required')
    root = '/repos/' + repo
    env = github(root + '/environments/production')
    rules = [r for r in env.get('protection_rules', []) if r.get('type') == 'required_reviewers']
    require(len(rules) == 1 and rules[0].get('prevent_self_review') is True,
            'production must prevent self-review')
    allowed = rules[0].get('reviewers', [])
    require(len(allowed) == 1 and allowed[0].get('type') == 'User'
            and allowed[0].get('reviewer', {}).get('login', '').lower() == reviewer,
            'unexpected production reviewer')
    require(env.get('can_admins_bypass') is False, 'production administrator bypass must be disabled')
    approvals = github(f"{root}/actions/runs/{os.environ['GITHUB_RUN_ID']}/approvals")
    matching = [review for review in approvals
                if any(e.get('name') == 'production' for e in review.get('environments', []))]
    require(matching and all(r.get('state') == 'approved' and
                             r.get('user', {}).get('login', '').lower() == reviewer for r in matching),
            'independent approval required for this production run')


def verify_reviewed_evidence(github, published, lock):
    """Recheck release PR and runs: immutable alone does not prove our publisher ran."""
    repo = lock['repository']
    matches = re.findall(r'Release PR: https://github.com/' + re.escape(repo) + r'/pull/([1-9][0-9]*)\n', published.get('body', ''))
    require(len(matches) == 1, 'reviewed release PR reference required')
    path = Path(__file__).resolve().parents[1] / 'releases/repository_release.py'
    spec = importlib.util.spec_from_file_location('repository_release_gate', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.api = github
    try:
        require(module.reviewed_lock(repo, int(matches[0])) == lock, 'published evidence differs from reviewed PR')
        module.verify_runs(lock)
    except ValueError as exc:
        require(False, str(exc))


def _binding(items, entry):
    matches = [a for a in items if entry in a.get('bindings', [])]
    require(len(matches) == 1 and matches[0]['bindings'] == [entry],
            'unique immutable operation binding required')
    return matches[0]


def verify_supplement(lock, entry, stage, evidence):
    """Compare like-for-like with the reviewed lock, never with manifest-supplied pins."""
    dev = lock['development']
    if evidence.get('kind') == 's3':
        require(stage == 'backend' and entry.startswith('lambda-'), 'unsupported package binding')
        package = _binding(dev.get('lambda_packages', []), entry)
        require(re.fullmatch('[0-9a-f]{64}', evidence.get('sha256', '')) and
                package.get('sha256') == evidence['sha256'], 'package differs from immutable release')
        return

    digest = evidence.get('digest', '')
    require(evidence.get('kind') == 'ecr' and re.fullmatch('sha256:[0-9a-f]{64}', digest),
            'exact image digest required')
    if stage == 'backend':
        pin = _binding(dev.get('image_pins', []), entry)
        require(evidence.get('container') == 'adot-collector' and pin.get('kind') == 'image' and
                re.fullmatch(r'[^@\s]+@' + re.escape(digest), pin.get('uri', '')) and
                pin.get('digest', digest) == digest, 'collector differs from immutable release')
    elif stage == 'verify':
        require(entry == 'onboarding-verify' and lock['repository'] == 'VelnorLabs/velnor-evals',
                'unsupported verification binding')
        pin = _binding(dev.get('image_pins', []), 'evals')
        require(pin.get('kind') == 'image' and pin.get('digest') == digest and
                dev.get('package_evidence', {}).get('oci_manifest_digest') == digest,
                'verifier differs from immutable release')
    else:
        # Legacy locks recorded the OCI manifest in a single labelled sentence.
        # An archive checksum, configuration digest or arbitrary hash is never a pin.
        require(entry == stage and stage in ('migration-check', 'migrate') and
                lock['repository'] == 'VelnorLabs/velnor-plane-api', 'unsupported migration binding')
        summary = lock.get('change_summary', '')
        pins = re.findall(r'(?:^|\. )The Linux amd64 migration task in GitHub artifact [1-9][0-9]* '
                          r'has archive SHA-256 [0-9a-f]{64} and embedded OCI manifest digest '
                          r'(sha256:[0-9a-f]{64})\.(?= |$)', summary)
        require(pins == [digest] and summary.count('sha256:') == 1,
                'migration manifest differs from immutable release')


def _unique(pairs):
    require(len(dict(pairs)) == len(pairs), 'duplicate signed JSON field')
    return dict(pairs)


def verify_signature(evidence, public_key):
    """Verify a detached Cosign simple-signing payload using independent trust."""
    try:
        payload = base64.b64decode(evidence['payload'], validate=True)
        signature = base64.b64decode(evidence['signature'], validate=True)
        critical = json.loads(payload, object_pairs_hook=_unique)['critical']
        require(critical['type'] == 'cosign container image signature' and
                critical['image']['docker-manifest-digest'] == evidence['digest'],
                'signature subject does not match the locked image')
        require(isinstance(public_key, str) and public_key.startswith('-----BEGIN PUBLIC KEY-----') and signature,
                'protected image verification key and signature required')
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / 'public.pem'
            sig = Path(directory) / 'signature'
            key.write_text(public_key)
            sig.write_bytes(signature)
            result = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(key),
                                     '-signature', str(sig)], input=payload, capture_output=True, timeout=10)
            require(result.returncode == 0, 'image signature verification failed')
    except (KeyError, TypeError, ValueError, AttributeError, OSError, subprocess.SubprocessError):
        require(False, 'invalid image signature evidence')


def _verify_supplements(github, release, targets, locks):
    proofs = release.get('supplementary_evidence', {})
    if targets is None:
        require(not proofs, 'project bindings required for supplementary evidence')
        return
    key = None
    checked = set()
    for entry, project in targets['projects'].items():
        stage = project['stage']
        lock = locks[project['component']]
        if stage == 'backend' and any(entry in p.get('bindings', [])
                                      for p in lock['development'].get('image_pins', [])):
            require(entry in proofs, 'required collector evidence is missing')
        if entry not in proofs:
            continue
        proof = proofs[entry]
        verify_supplement(lock, entry, stage, proof)
        if proof['kind'] == 'ecr':
            if key is None:
                # Never accept a signer or public key supplied by the evidence itself.
                try:
                    key = github('/repos/VelnorLabs/.github/environments/production/variables/'
                                 'PRODUCTION_IMAGE_VERIFY_KEY')['value']
                except (KeyError, OSError, TypeError, ValueError):
                    require(False, 'protected image verification key unavailable')
            verify_signature(proof, key)
        checked.add(entry)
    require(checked == set(proofs), 'unbound supplementary evidence')


def versions(github, release, components=None, targets=None):
    locks = {}
    for name, component in release['components'].items():
        if components is not None and name not in components:
            continue
        version = component.get('version', '')
        require(isinstance(version, str) and re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version), 'repository release version required: ' + name)
        root = '/repos/' + component['repository']
        tag = 'release/v' + version
        published = github(f'{root}/releases/tags/{quote(tag, safe="")}')
        require(published.get('immutable') is True and not published.get('draft') and not published.get('prerelease'), 'published immutable release required: ' + name)
        ref = github(f'{root}/git/ref/tags/{tag}')
        require(ref.get('object', {}).get('type') == 'commit' and ref['object']['sha'] == component['source_sha'], 'repository tag SHA mismatch: ' + name)
        blocks = re.findall(r'```json\n(.*?)\n```', published.get('body', ''), re.S)
        require(len(blocks) == 1, 'release lock evidence missing: ' + name)
        lock = json.loads(blocks[0], object_pairs_hook=_unique)
        canonical = json.dumps(lock, sort_keys=True, separators=(',', ':')).encode()
        require(hashlib.sha256(canonical).hexdigest() == component.get('release_lock_sha256'), 'release lock checksum mismatch: ' + name)
        require(lock.get('repository') == component['repository'] and lock.get('version') == version and
                lock.get('source_sha') == component['source_sha'] and lock.get('artifacts') == component['artifacts'], 'release lock does not match platform component: ' + name)
        require(any(run.get('run_id') == component['ci_run_id'] and run.get('workflow') == component['ci_workflow'] for run in lock.get('validation_runs', [])), 'platform CI differs from release evidence')
        require(lock.get('development', {}).get('validated') is True, 'Development validation missing')
        verify_reviewed_evidence(github, published, lock)
        locks[name] = lock
    if components is None:
        _verify_supplements(github, release, targets, locks)
