// Modified by r0, 2026
var __classPrivateFieldSet = (this && this.__classPrivateFieldSet) || function (receiver, state, value, kind, f) {
    if (kind === "m") throw new TypeError("Private method is not writable");
    if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a setter");
    if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot write private member to an object whose class did not declare it");
    return (kind === "a" ? f.call(receiver, value) : f ? f.value = value : state.set(receiver, value)), value;
};
var __classPrivateFieldGet = (this && this.__classPrivateFieldGet) || function (receiver, state, kind, f) {
    if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a getter");
    if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot read private member from an object whose class did not declare it");
    return kind === "m" ? f : kind === "a" ? f.call(receiver) : f ? f.value : state.get(receiver);
};
var _ConfigVerifier_instances, _ConfigVerifier_rootKeys, _ConfigVerifier_verify;
/**
 * Approvals of configs and artifact freshness: each is a bundle over an
 * in-toto statement whose predicate carries an RFC 3161 timestamp of the
 * statement's canonical core; that timestamp, not the log, establishes when
 * the approval was made. A config approval is signed either with a pinned
 * key or, for a certified registry deployment, with a short-lived registry
 * certificate that assigns the registry ID and is itself timestamped and
 * rooted in a pinned registry key.
 */
import { RUNTIME_REPO, validateRuntimeReference } from "../../document/collateral/runtime.js";
import { sha256, toHex } from "../bytes.js";
import { decodeBase64, decodeLowerHex } from "../canonical.js";
import { map, object, str, struct } from "../json/decode.js";
import { strictParse } from "../json/index.js";
import { configRuntime, MAX_CONFIG_SIZE } from "../runtime/config.js";
import * as semver from "../semver.js";
import { parseBundle } from "../sigstore/bundle.js";
import { signedTimestamp, verifyCertifiedBundle } from "../sigstore/certified.js";
import { pinnedKeys, verifyKeyedBundle } from "../sigstore/keyed.js";
import { endorsementReference, MAX_STATEMENT_SIZE, MAX_TIMESTAMP_SIZE, timestampInput, verifyTimestamp } from "../sigstore/timestamp.js";
import { PUBLIC_SIGNING_KEY_PEM } from "../../trust/signing-keys.js";
import { SHA256_DIGEST_RE } from "./reference.js";
import { CERTIFICATE_CLOCK_SKEW_MS, verifySigningCertificate } from "./registry-certificate.js";
import { checkTime, newTimePolicy } from "./time.js";
export const IN_TOTO_STATEMENT_V1 = "https://in-toto.io/Statement/v1";
export const CONFIG_ENDORSEMENT_PREDICATE_TYPE = "https://tinfoil.sh/predicate/config-endorsement/v1";
export const CONFIG_ENDORSEMENT_PREDICATE_TYPE_V2 = "https://tinfoil.sh/predicate/config-endorsement/v2";
export const ARTIFACT_FRESHNESS_PREDICATE_TYPE = "https://tinfoil.sh/predicate/artifact-freshness/v1";
export const KIND_PLATFORM = "platform";
export const KIND_RUNTIME = "runtime";
export const PLATFORM_ARTIFACT_NAME = "platform-endorsements.json";
export const PLATFORM_TAG_PREFIX = "platform-";
const RUNTIME_NAME_PREFIX = "tinfoil-inference-";
const RUNTIME_NAME_SUFFIX = "-manifest.json";
/** Registry IDs are URIs under this prefix; the wire form keeps its historical path. */
export const REGISTRY_ID_PREFIX = "https://registry.tinfoil.sh/scopes/";
export const PUBLIC_REGISTRY_ID = REGISTRY_ID_PREFIX + "public";
const REGISTRY_ID_HEX_LEN = 32;
/** The domain prefixes of the timestamped canonical cores. */
const CONFIG_FRESHNESS_DOMAIN = "tinfoil-config-freshness/v1\0";
const CONFIG_FRESHNESS_DOMAIN_V2 = "tinfoil-config-freshness/v2\0";
const ARTIFACT_FRESHNESS_DOMAIN = "tinfoil-artifact-freshness/v1\0";
const MAX_SLUG_LENGTH = 63;
const MAX_REVISION_LENGTH = 128;
const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const REVISION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const STATEMENT_MEMBERS = ["_type", "subject", "predicateType", "predicate"];
const SUBJECT_MEMBERS = ["name", "digest"];
const FRESHNESS_MEMBERS = ["rfc3161Timestamp"];
const CONFIG_PREDICATE_MEMBERS = ["scope", "runtime", "freshness"];
const RUNTIME_MEMBERS = ["repo", "tag", "digest"];
const ARTIFACT_PREDICATE_MEMBERS = ["kind", "repo", "tag", "freshness"];
/** Tinfoil's embedded public signing keys. */
export function publicSigningKeys() {
    return pinnedKeys([PUBLIC_SIGNING_KEY_PEM]);
}
// ---------------------------------------------------------------- names and registry IDs
/** The public registry ID, or a canonical private one: a 128-bit lowercase-hex identifier under the prefix. */
export function validateRegistryID(registryID) {
    if (registryID === PUBLIC_REGISTRY_ID)
        return;
    if (registryID.startsWith(REGISTRY_ID_PREFIX)) {
        const id = registryID.slice(REGISTRY_ID_PREFIX.length);
        if (id.length === REGISTRY_ID_HEX_LEN && /^[0-9a-f]+$/.test(id))
            return;
    }
    throw new Error("registry ID must be a canonical registry URI");
}
/** A canonical /org/project identity: exactly two slug components after a leading slash. */
export function validateConfigIdentity(identity) {
    const parts = identity.split("/");
    if (parts.length !== 3 || parts[0] !== "")
        throw new Error(`invalid config identity ${JSON.stringify(identity)}`);
    for (const part of parts.slice(1))
        validateIdentityComponent(part);
}
/** A lowercase slug of at most 63 characters. */
export function validateIdentityComponent(part) {
    if (part.length > MAX_SLUG_LENGTH || !SLUG_RE.test(part))
        throw new Error(`invalid config identity component ${JSON.stringify(part)}`);
}
/** A revision: alphanumeric start, then alphanumerics, '.', '_' or '-', at most 128 characters. */
export function validateRevision(revision) {
    if (revision.length > MAX_REVISION_LENGTH || !REVISION_RE.test(revision))
        throw new Error(`invalid config revision ${JSON.stringify(revision)}`);
}
/** Splits a versioned config name at its last '/' into a validated identity and revision. */
export function parseConfigName(name) {
    if (name.includes("\0"))
        throw new Error("invalid config name");
    const last = name.lastIndexOf("/");
    if (last < 0)
        throw new Error("config name has no revision");
    const identity = name.slice(0, last);
    const revision = name.slice(last + 1);
    validateConfigIdentity(identity);
    validateRevision(revision);
    return { identity, revision };
}
/** Bounds the payload and decodes the statement envelope with the given predicate members. */
function decodeStatement(payload, predicateMembers) {
    if (payload.length === 0 || payload.length > MAX_STATEMENT_SIZE)
        throw new Error("statement size is outside allowed bounds");
    const s = object(strictParse(payload), "statement", STATEMENT_MEMBERS);
    return { s, predicate: struct(s, "predicate", predicateMembers) };
}
/** Exactly one subject with exactly one digest, under "sha256", lowercase hex. */
function singleSubject(s, what) {
    const list = s.get("subject");
    const subjects = list === undefined || list === null ? [] : list;
    if (!Array.isArray(subjects))
        throw new Error("subject is not an array");
    if (subjects.length !== 1)
        throw new Error(`${what} requires exactly one subject`);
    const subject = object(subjects[0], "subject[0]", SUBJECT_MEMBERS);
    const digests = map(subject, "digest", (v) => {
        if (v === null)
            return "";
        if (typeof v !== "string")
            throw new Error("subject digest is not a string");
        return v;
    });
    const digest = digests.get("sha256") ?? "";
    if (digests.size !== 1 || !SHA256_DIGEST_RE.test(digest))
        throw new Error("subject requires one lowercase SHA-256 digest");
    return { name: str(subject, "name"), digest };
}
/** The predicate's `freshness.rfc3161Timestamp`: required, non-empty, bounded. */
function innerTimestamp(predicate, what) {
    const freshness = predicate.get("freshness");
    if (freshness === undefined || freshness === null)
        throw new Error(`${what} requires an inner timestamp`);
    const encoded = str(object(freshness, "freshness", FRESHNESS_MEMBERS), "rfc3161Timestamp");
    const timestamp = encoded === "" ? new Uint8Array() : decodeBase64("rfc3161Timestamp", encoded);
    if (timestamp.length === 0)
        throw new Error(`${what} requires an inner timestamp`);
    if (timestamp.length > MAX_TIMESTAMP_SIZE)
        throw new Error("inner timestamp exceeds size limit");
    return timestamp;
}
/**
 * Strict decode of a config endorsement statement: the in-toto v1 type, the
 * v1 or v2 predicate type (v2 requires a registry ID and a runtime
 * reference, v1 forbids both), one versioned config subject, and the inner
 * timestamp.
 */
export function parseConfigStatement(payload) {
    let decoded;
    try {
        decoded = decodeStatement(payload, CONFIG_PREDICATE_MEMBERS);
    }
    catch (err) {
        throw new Error(`decoding config endorsement: ${message(err)}`);
    }
    const { s, predicate } = decoded;
    const type = str(s, "_type");
    const predicateType = str(s, "predicateType");
    if (type !== IN_TOTO_STATEMENT_V1 || (predicateType !== CONFIG_ENDORSEMENT_PREDICATE_TYPE && predicateType !== CONFIG_ENDORSEMENT_PREDICATE_TYPE_V2)) {
        throw new Error("unsupported config endorsement statement type");
    }
    const registryID = str(predicate, "scope");
    const runtimeValue = predicate.get("runtime");
    let runtime;
    if (runtimeValue !== undefined && runtimeValue !== null) {
        const r = object(runtimeValue, "runtime", RUNTIME_MEMBERS);
        runtime = { repo: str(r, "repo"), tag: str(r, "tag"), digest: str(r, "digest") };
    }
    if (predicateType === CONFIG_ENDORSEMENT_PREDICATE_TYPE_V2) {
        validateRegistryID(registryID);
        if (runtime === undefined)
            throw new Error("config endorsement requires a runtime reference");
        validateRuntimeReference(runtime);
    }
    else if (runtime !== undefined || registryID !== "") {
        throw new Error("v1 config endorsement cannot contain a runtime reference");
    }
    const subject = singleSubject(s, "config endorsement");
    parseConfigName(subject.name);
    const timestamp = innerTimestamp(predicate, "config endorsement");
    return { type, subject, predicateType, registryID, ...(runtime === undefined ? {} : { runtime }), timestamp };
}
/** The domain-separated canonical core a config endorsement's timestamp covers. */
export function configTimestampInput(s) {
    const predicate = new Map();
    if (s.registryID !== "")
        predicate.set("scope", s.registryID);
    if (s.runtime !== undefined) {
        predicate.set("runtime", new Map([["repo", s.runtime.repo], ["tag", s.runtime.tag], ["digest", s.runtime.digest]]));
    }
    const domain = s.predicateType === CONFIG_ENDORSEMENT_PREDICATE_TYPE_V2 ? CONFIG_FRESHNESS_DOMAIN_V2 : CONFIG_FRESHNESS_DOMAIN;
    return timestampInput(domain, statementCore(s, predicate));
}
/** Strict decode of an artifact-freshness statement: the in-toto v1 type, the artifact predicate, one subject, the inner timestamp. */
export function parseArtifactFreshnessStatement(payload) {
    const { s, predicate } = decodeStatement(payload, ARTIFACT_PREDICATE_MEMBERS);
    const type = str(s, "_type");
    const predicateType = str(s, "predicateType");
    const list = s.get("subject");
    const count = list === undefined || list === null ? 0 : Array.isArray(list) ? list.length : -1;
    if (type !== IN_TOTO_STATEMENT_V1 || predicateType !== ARTIFACT_FRESHNESS_PREDICATE_TYPE || count !== 1) {
        throw new Error("unsupported artifact freshness statement");
    }
    const subject = singleSubject(s, "artifact freshness");
    const artifact = {
        kind: str(predicate, "kind"),
        repo: str(predicate, "repo"),
        tag: str(predicate, "tag"),
        name: subject.name,
        digest: subject.digest,
    };
    validateFreshnessArtifact(artifact);
    const timestamp = innerTimestamp(predicate, "artifact freshness");
    return { type, subject, predicateType, artifact, timestamp };
}
/** The domain-separated canonical core an artifact-freshness timestamp covers. */
export function artifactFreshnessTimestampInput(s) {
    const predicate = new Map([["kind", s.artifact.kind], ["repo", s.artifact.repo], ["tag", s.artifact.tag]]);
    return timestampInput(ARTIFACT_FRESHNESS_DOMAIN, statementCore(s, predicate));
}
/** The statement with the given predicate members and no freshness, as canonicalization sees it. */
function statementCore(s, predicate) {
    return new Map([
        ["_type", s.type],
        ["subject", [new Map([["name", s.subject.name], ["digest", new Map([["sha256", s.subject.digest]])]])]],
        ["predicateType", s.predicateType],
        ["predicate", predicate],
    ]);
}
/** Validates the identity, revision, digest and registry ID pins; an empty pin is unset. */
export function validateConfigPins(policy) {
    if (policy.identity !== "")
        validateConfigIdentity(policy.identity);
    if (policy.revision !== "")
        validateRevision(policy.revision);
    if (policy.digest !== "" && !SHA256_DIGEST_RE.test(policy.digest))
        throw new Error("digest pin must be lowercase SHA-256");
    if (policy.registryIDs !== undefined)
        validateRegistryIDs(policy.registryIDs);
}
/** A non-empty list of canonical registry IDs without repeats. */
export function validateRegistryIDs(registryIDs) {
    if (registryIDs.length === 0)
        throw new Error("config registry IDs must not be empty");
    registryIDs.forEach((registryID, i) => {
        validateRegistryID(registryID);
        if (registryIDs.slice(0, i).includes(registryID))
            throw new Error("duplicate config registry ID");
    });
}
function configTimePolicy(policy) {
    validateConfigPins(policy);
    return newTimePolicy(policy.now, policy.maxAgeMs, policy.futureSkewMs);
}
export class ConfigVerifier {
    /**
     * @internal `keys` sign key-signed approvals. `rootKeys`, when given, are
     * the registry roots that issue registry certificates; under them a
     * registry (v2) approval must be certificate-signed and a key-signed
     * approval is public.
     */
    constructor(root, keys, rootKeys = []) {
        _ConfigVerifier_instances.add(this);
        this.root = root;
        this.keys = keys;
        /** The registry root keys; empty when the verifier trusts caller-pinned keys instead. */
        _ConfigVerifier_rootKeys.set(this, void 0);
        if (root.transparencyLogs.length === 0)
            throw new Error("Rekor trust is required");
        if (keys.length === 0)
            throw new Error("at least one independently trusted signing key is required");
        __classPrivateFieldSet(this, _ConfigVerifier_rootKeys, [...rootKeys], "f");
    }
    /**
     * Verifies a key-signed config approval: size bounds, the bundle's
     * statement names and pins the config, SHA-256 of `config` equals the
     * subject and the pin (or, with no config bytes, the endorsement is a v2
     * statement that pins the digest alone), the endorsed runtime equals the
     * config's own pin, the bundle verifies under a pinned key, and the
     * predicate's timestamp falls inside the policy window. Under registry
     * roots a registry (v2) statement rejects here: it must be certified.
     */
    verify(config, bundleJson, policy) {
        return __classPrivateFieldGet(this, _ConfigVerifier_instances, "m", _ConfigVerifier_verify).call(this, config, bundleJson, undefined, policy);
    }
    /**
     * Verifies a certificate-signed config approval: the bundle's RFC 3161
     * timestamp fixes the signing time inside the policy window, the signing
     * certificate is authenticated at that time under `issuerDer` and the
     * registry roots, its registry ID equals the statement's, the bundle
     * verifies under the certificate, and the inner timestamp does not follow
     * the signing time by more than the allowed skew.
     */
    verifyCertified(config, bundleJson, issuerDer, policy) {
        if (__classPrivateFieldGet(this, _ConfigVerifier_rootKeys, "f").length === 0)
            throw new Error("registry root trust is not configured");
        if (issuerDer.length === 0)
            throw new Error("certified registry verification requires an issuer certificate");
        return __classPrivateFieldGet(this, _ConfigVerifier_instances, "m", _ConfigVerifier_verify).call(this, config, bundleJson, issuerDer, policy);
    }
}
_ConfigVerifier_rootKeys = new WeakMap(), _ConfigVerifier_instances = new WeakSet(), _ConfigVerifier_verify = async function _ConfigVerifier_verify(config, bundleJson, issuerDer, policy) {
    if (config !== undefined && (config.length === 0 || config.length > MAX_CONFIG_SIZE))
        throw new Error("config size is outside allowed bounds");
    const window = configTimePolicy(policy);
    const bundle = parseBundle(bundleJson);
    const payload = bundle.dsse.payload;
    const s = parseConfigStatement(payload);
    const { identity, revision } = parseConfigName(s.subject.name);
    if ((policy.identity !== "" && identity !== policy.identity) || (policy.revision !== "" && revision !== policy.revision)) {
        throw new Error("config endorsement does not match the pinned identity or revision");
    }
    const hexDigest = s.subject.digest;
    if (policy.digest !== "" && policy.digest !== hexDigest)
        throw new Error("config endorsement does not match the pinned digest");
    if (config === undefined) {
        if (s.predicateType !== CONFIG_ENDORSEMENT_PREDICATE_TYPE_V2)
            throw new Error("digest verification requires a v2 config endorsement");
    }
    else {
        if (toHex(await sha256(config)) !== hexDigest)
            throw new Error("config bytes do not match the endorsed digest");
        if (s.runtime !== undefined) {
            const runtime = configRuntime(config);
            if (runtime.repo !== s.runtime.repo || runtime.tag !== s.runtime.tag || runtime.digest !== s.runtime.digest) {
                throw new Error("config runtime does not match the endorsed runtime");
            }
        }
    }
    const digest = decodeLowerHex("subject digest", hexDigest, 32);
    let registryID = "";
    let hint;
    let signatureTime;
    if (issuerDer !== undefined) {
        if (s.predicateType !== CONFIG_ENDORSEMENT_PREDICATE_TYPE_V2)
            throw new Error("certified registry endorsement requires a v2 statement");
        signatureTime = await signedTimestamp(this.root, bundle);
        if (signatureTime > window.latest)
            throw new Error("signature timestamp is in the future");
        if (bundle.certificate === undefined)
            throw new Error("certified approval bundle must carry a signing certificate");
        const signing = await verifySigningCertificate(bundle.certificate, issuerDer, __classPrivateFieldGet(this, _ConfigVerifier_rootKeys, "f"), signatureTime, validateRegistryID);
        registryID = signing.registryID;
        if (registryID !== s.registryID)
            throw new Error("certificate registry ID does not match signed registry ID");
        hint = await verifyCertifiedBundle(this.root, bundle, signing.certificate, digest);
    }
    else {
        if (__classPrivateFieldGet(this, _ConfigVerifier_rootKeys, "f").length !== 0 && s.predicateType === CONFIG_ENDORSEMENT_PREDICATE_TYPE_V2) {
            throw new Error("v2 registry endorsement requires an issuer certificate");
        }
        hint = await verifyKeyedBundle(this.root, bundle, this.keys, digest);
        if (__classPrivateFieldGet(this, _ConfigVerifier_rootKeys, "f").length !== 0)
            registryID = PUBLIC_REGISTRY_ID;
    }
    if (policy.registryIDs !== undefined && !policy.registryIDs.includes(registryID)) {
        throw new Error("config registry ID is not accepted by the caller");
    }
    let approvalTime;
    try {
        approvalTime = await verifyTimestamp(this.root, s.timestamp, configTimestampInput(s));
        checkTime(window, approvalTime);
    }
    catch (err) {
        throw new Error(`inner timestamp: ${message(err)}`);
    }
    if (signatureTime !== undefined && approvalTime.getTime() > signatureTime.getTime() + CERTIFICATE_CLOCK_SKEW_MS) {
        throw new Error("approval timestamp follows signature timestamp");
    }
    return {
        name: s.subject.name,
        digest: hexDigest,
        reference: await endorsementReference(payload),
        signingKeyHint: hint,
        approvalTime,
        ...(s.runtime === undefined ? {} : { runtime: s.runtime }),
        registryID,
        ...(signatureTime === undefined ? {} : { signatureTime }),
    };
};
/** The manifest name of a runtime release at `tag`. */
export function runtimeArtifactName(tag) {
    return RUNTIME_NAME_PREFIX + tag + RUNTIME_NAME_SUFFIX;
}
/** Whether `name` is the versioned runtime manifest of `tag` (build metadata may follow the tag in the name). */
export function isRuntimeArtifactName(tag, name) {
    if (!name.startsWith(RUNTIME_NAME_PREFIX) || !name.endsWith(RUNTIME_NAME_SUFFIX))
        return false;
    const version = name.slice(RUNTIME_NAME_PREFIX.length, name.length - RUNTIME_NAME_SUFFIX.length);
    return semver.isValid(version) && version === tag + semver.build(version) && name === runtimeArtifactName(version);
}
/**
 * A platform artifact is cvmimage's platform-endorsements.json at a
 * "platform-" tag; a runtime artifact is cvmimage's versioned manifest. The
 * version must be canonical semver and the digest a lowercase SHA-256.
 */
export function validateFreshnessArtifact(a) {
    let version = a.tag;
    switch (a.kind) {
        case KIND_PLATFORM:
            if (!a.tag.startsWith(PLATFORM_TAG_PREFIX) || a.repo !== RUNTIME_REPO || a.name !== PLATFORM_ARTIFACT_NAME) {
                throw new Error("platform freshness requires the cvmimage platform artifact");
            }
            version = a.tag.slice(PLATFORM_TAG_PREFIX.length);
            break;
        case KIND_RUNTIME:
            if (a.repo !== RUNTIME_REPO || !isRuntimeArtifactName(a.tag, a.name)) {
                throw new Error("runtime freshness requires the versioned runtime manifest");
            }
            break;
        default:
            throw new Error(`unsupported freshness artifact kind ${JSON.stringify(a.kind)}`);
    }
    if (!semver.isValid(version) || semver.canonical(version) !== version)
        throw new Error("artifact tag must be a canonical semantic version");
    decodeLowerHex("artifact digest", a.digest, 32);
}
export class FreshnessVerifier {
    /** @internal */
    constructor(root, keys) {
        this.root = root;
        this.keys = keys;
        if (root.transparencyLogs.length === 0)
            throw new Error("Rekor trust is required");
        if (keys.length === 0)
            throw new Error("at least one independently trusted signing key is required");
    }
    /** Verifies an artifact-freshness approval of exactly `policy.artifact` within the policy window. */
    async verify(bundleJson, policy) {
        validateFreshnessArtifact(policy.artifact);
        const window = newTimePolicy(policy.now, policy.maxAgeMs, policy.futureSkewMs);
        const bundle = parseBundle(bundleJson);
        const payload = bundle.dsse.payload;
        const s = parseArtifactFreshnessStatement(payload);
        const a = s.artifact;
        const e = policy.artifact;
        if (a.kind !== e.kind || a.repo !== e.repo || a.tag !== e.tag || a.name !== e.name || a.digest !== e.digest) {
            throw new Error("freshness approval does not match the expected artifact");
        }
        const digest = decodeLowerHex("artifact digest", e.digest, 32);
        const hint = await verifyKeyedBundle(this.root, bundle, this.keys, digest);
        let approvalTime;
        try {
            approvalTime = await verifyTimestamp(this.root, s.timestamp, artifactFreshnessTimestampInput(s));
            checkTime(window, approvalTime);
        }
        catch (err) {
            throw new Error(`inner timestamp: ${message(err)}`);
        }
        return { ...e, reference: await endorsementReference(payload), signingKeyHint: hint, approvalTime };
    }
}
function message(err) {
    return err instanceof Error ? err.message : String(err);
}
