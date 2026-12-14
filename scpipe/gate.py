"""Admission gate: verify every piece of evidence for an image, then allow or deny.

The earlier stages *produce* evidence; this module is the only place that
*decides*. Given an image reference, a set of DSSE attestations and a policy,
it answers "may this run?" and explains every reason when the answer is no.

Checks, all of which must pass (fail closed - missing evidence is a deny):

1. ``image``       the reference is pinned by digest (a tag can be moved by
                   anyone with push rights), comes from an allowed repository,
                   matches the artifact bytes if given, and is not revoked.
2. ``signature``   at least one attestation verifies under a trusted key.
3. ``provenance``  a signed SLSA v1 statement about *this* digest says it was
                   built by a trusted builder from the expected repo/ref.
4. ``sbom``        a signed CycloneDX attestation about *this* digest exists
                   and lists no denied package/version, no look-alike of a
                   protected name, and internal packages at their pinned version.

The same policy file is rendered into a Kyverno ClusterPolicy
(:func:`render_kyverno`), so the Python gate and the in-cluster admission
controller enforce one source of truth and their verdicts can be compared.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .digest import digests_equal, file_digest, parse_digest
from .provenance import (CYCLONEDX_PREDICATE, SLSA_PREDICATE, ProvenancePolicy,
                         StatementError, check_provenance, check_sbom_statement,
                         parse_statement, subject_matches)
from .sbom import SBOMError, normalize_name
from .sign import (PAYLOAD_TYPE_INTOTO, VerificationError, load_envelope,
                   trusted_keys, verify_envelope)

CHECKS = ("image", "signature", "provenance", "sbom")


class PolicyError(ValueError):
    """The policy file itself is invalid; the gate refuses to run on it."""


# --------------------------------------------------------------------------- policy

@dataclass
class DenyRule:
    name: str                      # PEP 503-normalised
    versions: frozenset[str] = frozenset()  # empty = every version is denied
    reason: str = ""


@dataclass
class GatePolicy:
    keys: list[Path]
    provenance: ProvenancePolicy
    allowed_repositories: list[str] = field(default_factory=list)
    require_digest: bool = True
    revoked_digests: set[str] = field(default_factory=set)  # hex, no "sha256:"
    sbom_required: bool = True
    deny: list[DenyRule] = field(default_factory=list)
    protected_names: set[str] = field(default_factory=set)
    internal_pins: dict[str, str] = field(default_factory=dict)
    # Inputs only the Kyverno rendering needs (cluster-side image patterns
    # and the keyless signer identity that replaces local keys there).
    kyverno: dict = field(default_factory=dict)


# Unknown keys are an error: a typo such as "trusted_builder:" must not turn
# a check off silently by leaving the real key at its permissive default.
_TOP_KEYS = {"apiVersion", "kind", "keys", "image", "provenance", "sbom", "kyverno"}
_IMAGE_KEYS = {"require_digest", "allowed_repositories", "revoked_digests"}
_PROV_KEYS = {"trusted_builders", "repository", "allowed_refs"}
_SBOM_KEYS = {"required", "deny", "protected_names", "internal_pins"}
_KYVERNO_KEYS = {"image_patterns", "keyless_subject", "issuer", "name"}


def _check_keys(section: dict, allowed: set[str], where: str) -> None:
    if not isinstance(section, dict):
        raise PolicyError(f"{where} must be a mapping")
    extra = set(section) - allowed
    if extra:
        raise PolicyError(f"unknown key(s) in {where}: {sorted(extra)}")


def _str_list(value, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise PolicyError(f"{where} must be a list of non-empty strings")
    return value


def load_policy(path: str | Path) -> GatePolicy:
    path = Path(path)
    try:
        # safe_load: a policy file must never be able to construct objects.
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise PolicyError(f"policy is not valid YAML: {e}") from None
    _check_keys(doc, _TOP_KEYS, "policy")
    if doc.get("apiVersion") != "scpipe/v1" or doc.get("kind") != "GatePolicy":
        raise PolicyError("policy must be apiVersion: scpipe/v1, kind: GatePolicy")
    img = doc.get("image") or {}
    prov = doc.get("provenance") or {}
    sb = doc.get("sbom") or {}
    _check_keys(img, _IMAGE_KEYS, "image")
    _check_keys(prov, _PROV_KEYS, "provenance")
    _check_keys(sb, _SBOM_KEYS, "sbom")
    kv = doc.get("kyverno") or {}
    _check_keys(kv, _KYVERNO_KEYS, "kyverno")

    builders = _str_list(prov.get("trusted_builders"), "provenance.trusted_builders")
    if not builders:
        # No trusted builder = nothing could ever pass; almost surely a mistake.
        raise PolicyError("provenance.trusted_builders must not be empty")
    pp = ProvenancePolicy(set(builders), prov.get("repository"))
    if prov.get("allowed_refs") is not None:
        pp.allowed_refs = _str_list(prov["allowed_refs"], "provenance.allowed_refs")

    repos = _str_list(img.get("allowed_repositories"), "image.allowed_repositories")
    revoked = set()
    for d in _str_list(img.get("revoked_digests"), "image.revoked_digests"):
        try:
            revoked.add(parse_digest(d))
        except ValueError as e:
            raise PolicyError(f"image.revoked_digests: {e}") from None

    deny = []
    for i, rule in enumerate(sb.get("deny") or []):
        _check_keys(rule, {"name", "versions", "reason"}, f"sbom.deny[{i}]")
        try:
            name = normalize_name(str(rule.get("name", "")))
        except SBOMError as e:
            raise PolicyError(f"sbom.deny[{i}]: {e}") from None
        deny.append(DenyRule(name, frozenset(_str_list(rule.get("versions"), f"sbom.deny[{i}].versions")),
                             str(rule.get("reason", ""))))
    pins = sb.get("internal_pins") or {}
    if not isinstance(pins, dict):
        raise PolicyError("sbom.internal_pins must be a mapping name -> version")
    require_digest = img.get("require_digest", True)
    sbom_required = sb.get("required", True)
    if not isinstance(require_digest, bool) or not isinstance(sbom_required, bool):
        raise PolicyError("image.require_digest and sbom.required must be true/false")

    keys = [(path.parent / k) for k in _str_list(doc.get("keys"), "keys")]
    return GatePolicy(
        keys=keys, provenance=pp, allowed_repositories=repos,
        require_digest=require_digest, revoked_digests=revoked,
        sbom_required=sbom_required, deny=deny,
        protected_names={normalize_name(n) for n in _str_list(sb.get("protected_names"), "sbom.protected_names")},
        internal_pins={normalize_name(k): str(v) for k, v in pins.items()},
        kyverno=kv,
    )


# --------------------------------------------------------------------------- image refs

@dataclass(frozen=True)
class ImageRef:
    repository: str          # e.g. ghcr.io/owner/demo-app
    tag: str | None
    digest: str | None       # canonical "sha256:<hex>"


def parse_image_ref(ref: str) -> ImageRef:
    """Split ``repo[:tag][@sha256:hex]``. The digest, if present, is validated."""
    if not isinstance(ref, str) or not ref or any(c.isspace() for c in ref):
        raise ValueError(f"invalid image reference: {ref!r}")
    name, at, dig = ref.partition("@")
    digest = None
    if at:
        parse_digest(dig)  # raises on "sha256:ABC", short hex, other algorithms
        digest = dig
    # A ":" after the last "/" is a tag; one before it is a registry port.
    slash = name.rfind("/")
    colon = name.rfind(":")
    tag = None
    if colon > slash:
        name, tag = name[:colon], name[colon + 1:]
    if not name:
        raise ValueError(f"invalid image reference: {ref!r}")
    return ImageRef(name, tag, digest)


def repo_allowed(repository: str, allowed: list[str]) -> bool:
    """Exact repo or a path prefix ending at a "/" boundary.

    ``ghcr.io/owner`` must allow ``ghcr.io/owner/app`` but NOT
    ``ghcr.io/owner-evil/app``, which a plain startswith() would.
    """
    for a in allowed:
        a = a.rstrip("/")
        if repository == a or repository.startswith(a + "/"):
            return True
    return False


# --------------------------------------------------------------------------- SBOM rules

def _damerau1(a: str, b: str) -> bool:
    """True if a and b differ by exactly one edit (insert/delete/substitute/swap).

    Typosquats are overwhelmingly one keystroke away (``reqeusts``,
    ``requets``, ``requestss``); distance 1 catches them with few false hits.
    """
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (len(diff) == 2 and diff[1] == diff[0] + 1
                and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    if len(a) > len(b):
        a, b = b, a
    # b is one longer: deleting one char of b must yield a.
    return any(b[:i] + b[i + 1:] == a for i in range(len(b)))


def looks_like(name: str, protected: set[str]) -> str | None:
    """Return the protected name that ``name`` imitates, or None."""
    if name in protected:
        return None
    squashed = name.replace("-", "")
    for p in protected:
        # "py-yaml" vs "pyyaml": separators are free to an attacker.
        if squashed == p.replace("-", "") or _damerau1(name, p):
            return p
    return None


def sbom_violations(sbom: dict, policy: GatePolicy) -> list[str]:
    errs = []
    for c in sbom.get("components", []):
        if not isinstance(c, dict) or c.get("type") != "library":
            continue
        try:
            name = normalize_name(str(c.get("name", "")))
        except SBOMError as e:
            errs.append(f"sbom: {e}")
            continue
        version = str(c.get("version", ""))
        for rule in policy.deny:
            if rule.name == name and (not rule.versions or version in rule.versions):
                why = f" ({rule.reason})" if rule.reason else ""
                errs.append(f"sbom: denied package {name}=={version}{why}")
        twin = looks_like(name, policy.protected_names)
        if twin:
            errs.append(f"sbom: {name} looks like protected package {twin} (typosquat?)")
        pin = policy.internal_pins.get(name)
        # A public package squatting an internal name usually arrives with a
        # huge version (99.0.0) so resolvers prefer it: dependency confusion.
        if pin is not None and version != pin:
            errs.append(f"sbom: internal package {name}=={version}, expected =={pin}")
    return errs


# --------------------------------------------------------------------------- decision

@dataclass
class Decision:
    image: str
    allow: bool
    checks: dict[str, bool]
    reasons: list[str]

    def to_json(self) -> str:
        return json.dumps({"image": self.image, "allow": self.allow,
                           "checks": self.checks, "reasons": self.reasons},
                          sort_keys=True, indent=2)


def evaluate(image: str, attestations: list[dict], policy: GatePolicy,
             trusted: dict | None = None, artifact_digest: str | None = None) -> Decision:
    """Pure decision function: no I/O, so every attack scenario is a unit test.

    ``attestations`` are parsed DSSE envelopes; ``trusted`` maps keyid -> key
    (defaults to the policy's key files).
    """
    reasons: dict[str, list[str]] = {c: [] for c in CHECKS}
    if trusted is None:
        trusted = trusted_keys(policy.keys)
    if not trusted:
        reasons["signature"].append("no trusted keys configured")

    # 1. image reference ----------------------------------------------------
    digest = None
    try:
        ref = parse_image_ref(image)
    except ValueError as e:
        reasons["image"].append(str(e))
        ref = None
    if ref is not None:
        digest = ref.digest
        if digest is None and policy.require_digest:
            reasons["image"].append("image is referenced by tag, not by digest")
        if policy.allowed_repositories and not repo_allowed(ref.repository, policy.allowed_repositories):
            reasons["image"].append(f"repository {ref.repository!r} not allowed")
        if digest and parse_digest(digest) in policy.revoked_digests:
            # Signed once is not trusted forever: a vulnerable old release
            # keeps its valid signature, so replay is stopped by revocation.
            reasons["image"].append(f"digest {digest} is revoked")
    if artifact_digest is not None:
        if digest is None:
            digest = artifact_digest  # tag-only ref: evaluate the bytes we were given
        elif not digests_equal(digest, artifact_digest):
            reasons["image"].append("artifact bytes do not match the referenced digest")

    # 2-4. attestations -----------------------------------------------------
    verified_any = False
    prov_ok = sbom_ok = False
    prov_problems: list[str] = []
    sbom_problems: list[str] = []
    for i, env in enumerate(attestations):
        try:
            v = verify_envelope(env, trusted, PAYLOAD_TYPE_INTOTO)
            stmt = parse_statement(v.payload)
        except (VerificationError, StatementError) as e:
            reasons["signature"].append(f"attestation {i}: {e}")
            continue
        verified_any = True
        if digest is None or not subject_matches(stmt, digest):
            # Valid signature, wrong subject: evidence about some other image.
            continue
        if stmt.get("predicateType") == SLSA_PREDICATE:
            p = check_provenance(stmt, digest, policy.provenance)
            prov_ok = prov_ok or not p
            prov_problems += [f"attestation {i}: {x}" for x in p]
        elif stmt.get("predicateType") == CYCLONEDX_PREDICATE:
            p = check_sbom_statement(stmt, digest)
            p += sbom_violations(stmt["predicate"], policy) if not p else []
            sbom_ok = sbom_ok or not p
            sbom_problems += [f"attestation {i}: {x}" for x in p]
    if not verified_any:
        reasons["signature"].append("no attestation verified under a trusted key")
    if not prov_ok:
        reasons["provenance"] += prov_problems or ["no signed SLSA provenance for this digest"]
    if policy.sbom_required and not sbom_ok:
        reasons["sbom"] += sbom_problems or ["no signed SBOM attestation for this digest"]
    elif not policy.sbom_required and sbom_problems:
        # An SBOM that is present but bad still denies, even if optional.
        reasons["sbom"] += sbom_problems

    checks = {c: not reasons[c] for c in CHECKS}
    flat = [f"{c}: {r}" for c in CHECKS for r in reasons[c]]
    return Decision(image, all(checks.values()), checks, flat)


def evaluate_files(image: str, attestation_paths: list[str | Path], policy: GatePolicy,
                   extra_pubs: list[str | Path] = (), artifact: str | Path | None = None) -> Decision:
    """CLI wrapper: load envelopes/keys from disk, then call :func:`evaluate`."""
    trusted = trusted_keys(list(policy.keys) + list(extra_pubs))
    envs, load_errors = [], []
    for p in attestation_paths:
        try:
            envs.append(load_envelope(p))
        except (OSError, VerificationError) as e:
            load_errors.append(f"signature: {Path(p).name}: {e}")
    dec = evaluate(image, envs, policy, trusted,
                   file_digest(artifact) if artifact else None)
    if load_errors:
        dec.reasons = load_errors + dec.reasons
        dec.checks["signature"] = False
        dec.allow = False
    return dec


# --------------------------------------------------------------------------- Kyverno

def _jmes_str(s: str) -> str:
    # JMESPath raw string literal; policy names are PEP 508 names / versions,
    # but escape quotes anyway so a policy value can never break the query.
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def render_kyverno(policy: GatePolicy, *, image_patterns: list[str],
                   keyless_subject: str, issuer: str = "https://token.actions.githubusercontent.com",
                   name: str = "scpipe-verify-images",
                   allowed_repositories: list[str] | None = None) -> dict:
    """Translate the gate policy into a Kyverno ClusterPolicy (verifyImages).

    Expressible in Kyverno: signature (keyless attestor), digest pinning
    (verifyDigest/mutateDigest), SLSA builder/repo/ref conditions, SBOM deny
    rules and internal pins. NOT expressible (Python gate only): typosquat
    edit distance and revoked digests - the verdict comparison
    (scripts/kyverno_compare.py) differs on exactly those scenarios.

    verifyImages only runs for images that match ``imageReferences``; an
    image from any other repository is silently *skipped*, not denied. The
    second rule closes that hole by rejecting Pods whose images are outside
    the allowed repositories (the comparison found R4 passing without it).
    """
    if allowed_repositories is None:
        allowed_repositories = policy.allowed_repositories
    attestor = {"entries": [{"keyless": {
        "subject": keyless_subject, "issuer": issuer,
        "rekor": {"url": "https://rekor.sigstore.dev"}}}]}
    pp = policy.provenance
    slsa_conds = [{
        "key": "{{ runDetails.builder.id }}", "operator": "AnyIn",
        "value": sorted(pp.trusted_builders)}]
    if pp.repository:
        slsa_conds.append({"key": "{{ buildDefinition.externalParameters.repository }}",
                           "operator": "Equals", "value": pp.repository})
    slsa_conds.append({"key": "{{ buildDefinition.externalParameters.ref }}",
                       "operator": "AnyIn", "value": list(pp.allowed_refs)})
    attestations = [{"type": SLSA_PREDICATE, "attestors": [attestor],
                     "conditions": [{"all": slsa_conds}]}]
    sbom_conds = []
    for rule in policy.deny:
        q = f"name=={_jmes_str(rule.name)}"
        if rule.versions:
            q += " && (" + " || ".join(f"version=={_jmes_str(v)}" for v in sorted(rule.versions)) + ")"
        sbom_conds.append({"key": f"{{{{ components[?{q}] | length(@) }}}}",
                           "operator": "Equals", "value": 0,
                           "message": rule.reason or f"denied package {rule.name}"})
    for pkg, ver in sorted(policy.internal_pins.items()):
        sbom_conds.append({
            "key": f"{{{{ components[?name=={_jmes_str(pkg)} && version!={_jmes_str(ver)}] | length(@) }}}}",
            "operator": "Equals", "value": 0,
            "message": f"internal package {pkg} must be =={ver}"})
    if policy.sbom_required:
        att = {"type": CYCLONEDX_PREDICATE, "attestors": [attestor]}
        if sbom_conds:
            att["conditions"] = [{"all": sbom_conds}]
        attestations.append(att)
    verify_rule = {
        "name": "verify-signature-provenance-sbom",
        "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
        "verifyImages": [{
            "imageReferences": list(image_patterns),
            "mutateDigest": True,    # rewrite tag -> digest at admission
            "verifyDigest": True,    # and refuse tag-only images
            "required": True,        # unsigned images are denied, not skipped
            "attestors": [attestor],
            "attestations": attestations,
        }],
    }
    rules = _render_rules(verify_rule, list(allowed_repositories))
    return {
        "apiVersion": "kyverno.io/v1",
        "kind": "ClusterPolicy",
        "metadata": {"name": name, "annotations": {
            "policies.kyverno.io/description":
                "Generated by `scpipe gate --emit-kyverno` from policy/gate-policy.yaml. Do not edit by hand."}},
        "spec": {
            "validationFailureAction": "Enforce",  # deny, not just audit
            "background": False,
            "webhookTimeoutSeconds": 30,
            "rules": rules,
        },
    }


def _render_rules(verify_rule: dict, allowed_repositories: list[str]) -> list[dict]:
    rules = [verify_rule]
    if allowed_repositories:
        alt = " | ".join(kyverno_repo_patterns(allowed_repositories))
        # "=(...)": optional anchors - the list is checked only if present.
        rules.append({
            "name": "restrict-image-repositories",
            "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
            "validate": {
                "message": "images must come from an allowed repository",
                "pattern": {"spec": {
                    "containers": [{"image": alt}],
                    "=(initContainers)": [{"image": alt}],
                    "=(ephemeralContainers)": [{"image": alt}],
                }},
            },
        })
    return rules


def kyverno_repo_patterns(allowed: list[str]) -> list[str]:
    """Kyverno wildcard patterns equivalent to :func:`repo_allowed`.

    Each allowed repository becomes ``repo/*`` (sub-paths), ``repo@*`` and
    ``repo:*`` (the repository itself by digest or tag). The "/" boundary is
    kept, so ``ghcr.io/owner/*`` never matches ``ghcr.io/owner-evil/app``.
    """
    out: list[str] = []
    for a in allowed:
        a = a.rstrip("/")
        out += [f"{a}/*", f"{a}@*", f"{a}:*"]
    return out


class _NoAliasDumper(yaml.SafeDumper):
    # The attestor dict is shared by reference; without this PyYAML emits
    # &id001/*id001 anchors, which are valid YAML but unreadable in review.
    def ignore_aliases(self, data):
        return True


def kyverno_yaml(doc: dict) -> str:
    # sort_keys=False keeps a human-readable order; the drift test compares
    # parsed YAML, not text, so formatting changes never cause false alarms.
    return yaml.dump(doc, Dumper=_NoAliasDumper, sort_keys=False, width=1000)


def kyverno_from_policy(policy: GatePolicy) -> dict:
    """Render using the policy file's own ``kyverno:`` section."""
    kv = policy.kyverno
    if not kv.get("image_patterns") or not kv.get("keyless_subject"):
        raise PolicyError("kyverno.image_patterns and kyverno.keyless_subject are required to render")
    extra = {k: kv[k] for k in ("issuer", "name") if k in kv}
    return render_kyverno(policy, image_patterns=_str_list(kv["image_patterns"], "kyverno.image_patterns"),
                          keyless_subject=kv["keyless_subject"], **extra)
