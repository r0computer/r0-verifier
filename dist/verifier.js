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
var _Verifier_instances, _Verifier_policy, _Verifier_prov, _Verifier_configVerifier, _Verifier_freshnessVerifier, _Verifier_roots, _Verifier_verify, _Verifier_requirePin, _Verifier_requiresConfigCollateral, _Verifier_codeReferences, _Verifier_witnessedAt, _Verifier_referencePins, _Verifier_configReferences, _Verifier_resolveConfig, _Verifier_authenticateContainers, _Verifier_resolveRuntime, _Verifier_resolvePlatform, _Verifier_approvedAt;
/**
 * The v3 verifier: parses and binds a document, authenticates its reference
 * values, authenticates the CPU quote, assembles the expected state and
 * validates the quote against it. Each step names the layer that rejects.
 */
import { VERIFIER_NAME, VERIFIER_VERSION } from "./version.js";
import { ARTIFACT_FRESHNESS_V1_FORMAT, FORMAT_V2, FORMAT_V3, FRESHNESS_ID_CODE, FRESHNESS_ID_PLATFORM, FRESHNESS_ID_RUNTIME, SIGSTORE_FRESHNESS_V1_FORMAT, } from "./document/collateral/collateral.js";
import { validateRuntimeReference } from "./document/collateral/runtime.js";
import { InvalidInputError, parse as parseDocument } from "./document/document.js";
import { UsageError, VerificationError, VerifyError } from "./errors.js";
import { sha256, toHex, utf8 } from "./internal/bytes.js";
import { decodeLowerHex } from "./internal/canonical.js";
import { ConfigVerifier, FreshnessVerifier, KIND_PLATFORM, KIND_RUNTIME, parseConfigName, PLATFORM_ARTIFACT_NAME, PUBLIC_REGISTRY_ID, publicSigningKeys, validateConfigPins, validateRegistryIDs, } from "./internal/endorsement/approval.js";
import { authenticateContainers } from "./internal/endorsement/container.js";
import { authenticateFreshness, MAX_FRESHNESS_AGE_MS } from "./internal/endorsement/freshness.js";
import { ProvenanceClient } from "./internal/endorsement/provenance.js";
import { parseReference } from "./internal/endorsement/reference.js";
import { authenticateRuntime } from "./internal/endorsement/runtime.js";
import { strictParse } from "./internal/json/index.js";
import { ARTIFACT_FORMAT, ARTIFACT_FORMAT_V2, parse as parseArtifact } from "./internal/policy/artifact.js";
import * as quote from "./internal/quote/quote.js";
import { configRuntime, MAX_CONFIG_SIZE } from "./internal/runtime/config.js";
import { decodeManifest, parseManifest } from "./internal/runtime/manifest.js";
import * as semver from "./internal/semver.js";
import { pinnedKeys } from "./internal/sigstore/keyed.js";
import { cloneExpected, REGISTER_SIZE } from "./measurement.js";
import { measuredKeys, ReportBuilder } from "./report.js";
import { verifiedFactsOf } from "./verification.js";
/** Only this module holds the token the constructor requires, so untyped code that calls it is refused. */
const BUILT_HERE = Symbol("Verifier");
/** Calls the private constructor; the class assigns it, as the only place the constructor can be called. */
let construct;
/**
 * Appraises v3 attestation documents against a fixed policy. Immutable once
 * built, and built only by {@link Verifier.create}: the constructor is
 * private, so type-checked code cannot call it, and a call from untyped
 * code is refused at runtime.
 */
export class Verifier {
    constructor(token, parts) {
        _Verifier_instances.add(this);
        _Verifier_policy.set(this, void 0);
        _Verifier_prov.set(this, void 0);
        _Verifier_configVerifier.set(this, void 0);
        _Verifier_freshnessVerifier.set(this, void 0);
        _Verifier_roots.set(this, void 0);
        if (token !== BUILT_HERE)
            throw new UsageError("verifier must be built with Verifier.create");
        __classPrivateFieldSet(this, _Verifier_policy, parts.policy, "f");
        __classPrivateFieldSet(this, _Verifier_prov, parts.prov, "f");
        __classPrivateFieldSet(this, _Verifier_configVerifier, parts.configVerifier, "f");
        __classPrivateFieldSet(this, _Verifier_freshnessVerifier, parts.freshnessVerifier, "f");
        __classPrivateFieldSet(this, _Verifier_roots, parts.roots, "f");
        this.freshnessMaxAgeMs = parts.policy.freshnessMaxAgeMs;
        this.pinnedRegisters = parts.policy.pinnedRegisters === undefined ? undefined : Object.freeze(cloneExpected(parts.policy.pinnedRegisters));
        // The properties describe the policy the verifier enforces, so neither can be changed after it is built.
        Object.freeze(this);
    }
    /**
     * Builds a verifier that trusts configs as `config` selects and applies
     * `policy`. Undefined `config` selects Tinfoil's public registry, and an
     * undefined or empty `policy` keeps every default: the embedded production
     * trust roots, Tinfoil's public artifact signing keys and a seven-day
     * freshness bound. Both are copied, so later changes by the caller have no
     * effect. Throws UsageError for an invalid field, an unknown `kind` among
     * them.
     */
    static async create(config, policy) {
        return buildVerifier(config, policy, {});
    }
    /**
     * Throws UsageError, without a document or network I/O, for a pin that
     * verification rejects whatever the document: one that names nothing under
     * default config trust, a malformed reference, a
     * `repo` set alone when the verifier verifies registry collateral only, or
     * a `project` that its config authorizer or embedded config cannot match.
     */
    checkPinVerifiability(pin) {
        const { repo, project } = pinOf(pin);
        __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_requirePin).call(this, repo, project);
        if (repo !== "") {
            usage(() => parseReference(repo));
            if (project === "" && __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_requiresConfigCollateral).call(this)) {
                throw new UsageError("configured trust verifies registry collateral only, which a GitHub repository pin cannot match");
            }
        }
        __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_referencePins).call(this, project);
    }
    /**
     * Appraises a nonce-bound v3 document against `pin` at the current time.
     * The document's collateral decides which part of `pin` applies.
     *
     * A document that it accepts resolves to a {@link VerificationReport}
     * whose `verifiedFacts` hold what the document proved; the caller must
     * bind its traffic to the keys in them and enforce their
     * `freshnessExpiresAt`. A document that it rejects rejects with a
     * {@link VerificationError} whose `report` shows the step that failed and
     * what the steps before it established. A {@link UsageError} carries no
     * report, because it reports a mistake in the caller's code rather than a
     * rejected document.
     */
    async verifyV3(docBytes, nonce, pin) {
        return this.verifyV3At(docBytes, nonce, pin, new Date());
    }
    /**
     * Like {@link verifyV3}, but `verificationTime` replaces the clock in every
     * time-bound check (freshness, vendor certificate and CRL validity), and
     * the report's `metadata.verifiedAt` reports it.
     */
    async verifyV3At(docBytes, nonce, pin, verificationTime) {
        if (!(verificationTime instanceof Date) || !Number.isFinite(verificationTime.getTime())) {
            throw new UsageError("verification time must be a valid date");
        }
        const { repo, project } = pinOf(pin);
        // A malformed pin is a usage error for any document.
        __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_requirePin).call(this, repo, project);
        if (repo !== "")
            usage(() => parseReference(repo));
        __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_referencePins).call(this, project);
        const now = new Date(verificationTime.getTime());
        const metadata = { verifier: { name: VERIFIER_NAME, version: VERIFIER_VERSION }, verifiedAt: now };
        const steps = new ReportBuilder();
        let verified;
        try {
            verified = await __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_verify).call(this, docBytes, nonce, repo, project, now, steps);
        }
        catch (err) {
            // A usage error passes through without a report; a step's rejection
            // becomes a VerificationError at its layer that carries the report.
            if (!(err instanceof StepFailure))
                throw err;
            // The step names its layer, so its message is the failing check's own, without the error's prefix.
            const report = steps.failed(err.layer, err.message, metadata);
            throw new VerificationError(err.message, { layer: err.layer, report, cause: err.cause });
        }
        return steps.passedAll(verified, metadata);
    }
}
_Verifier_policy = new WeakMap(), _Verifier_prov = new WeakMap(), _Verifier_configVerifier = new WeakMap(), _Verifier_freshnessVerifier = new WeakMap(), _Verifier_roots = new WeakMap(), _Verifier_instances = new WeakSet(), _Verifier_verify = 
/**
 * The verification itself: it records in `steps` each step that passes,
 * and the facts that the step establishes, from the values that the step
 * already computes. A rejection is a {@link StepFailure}.
 */
async function _Verifier_verify(docBytes, nonce, repo, project, now, steps) {
    const { doc, measured } = await at("envelope", async () => {
        let parsed;
        try {
            parsed = await parseDocument(docBytes, nonce);
        }
        catch (err) {
            if (err instanceof InvalidInputError)
                throw new UsageError(err.message, { cause: err });
            throw err;
        }
        return { doc: parsed, measured: await measuredKeys(parsed.cryptoMaterialItems()) };
    });
    steps.passed("envelope");
    steps.measured = measured;
    const refs = await at("provenance", async () => {
        switch (doc.collateralFormat()) {
            case FORMAT_V3:
                if (project === "" && repo !== "") {
                    throw new Error("document carries config registry collateral, but only a GitHub repository is pinned");
                }
                return __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_configReferences).call(this, doc, project, now);
            case FORMAT_V2:
                if (repo === "" && project !== "" && !__classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_requiresConfigCollateral).call(this)) {
                    throw new Error("document carries GitHub repository collateral, but only a registry project is pinned");
                }
                return __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_codeReferences).call(this, doc, repo, now);
            default:
                throw new Error(`unsupported collateral format ${JSON.stringify(doc.collateralFormat())}`);
        }
    });
    if (embedded(refs)) {
        steps.set("provenance", "skipped", "the verifier embeds every reference value, so there is no endorsement to authenticate");
    }
    else {
        steps.passed("provenance");
    }
    steps.expected = {
        configRepo: refs.artifact.repo,
        artifact: refs.artifact,
        ...(refs.config === undefined ? {} : { config: refs.config }),
        ...(refs.platform === undefined ? {} : { platform: refs.platform }),
    };
    const code = quote.codeMeasurement(refs.quote, doc.cpuEvidence().format);
    if (code !== undefined)
        steps.expected.codeMeasurement = code;
    const authenticated = await at("quote", () => quote.authenticate(doc.cpuEvidence(), doc.cpuEndorsements(), now, { dangerousTestOnlyRoots: __classPrivateFieldGet(this, _Verifier_roots, "f") }));
    steps.passed("quote");
    steps.measured.cpu = { measurement: authenticated.measurement };
    const expected = steps.expected;
    const assembled = await at("policy", async () => {
        try {
            return await quote.assemble(doc, refs.quote, __classPrivateFieldGet(this, _Verifier_policy, "f").pinnedRegisters, authenticated);
        }
        catch (err) {
            // The registers were resolved before the failure, so the report shows them.
            if (!(err instanceof quote.ResolvedError))
                throw err;
            expected.measurement = err.expected;
            throw err.cause;
        }
    });
    expected.measurement = assembled.expected;
    await at("policy", () => quote.validate(assembled));
    steps.passed("policy");
    return verifiedFactsOf({
        configRepo: refs.artifact.repo,
        codeDigest: refs.artifact.digest,
        codeTag: refs.artifact.tag,
        codeMeasurement: assembled.codeMeasurement,
        enclaveMeasurement: authenticated.measurement,
        cryptoMaterial: doc.cryptoMaterialItems(),
        config: refs.config,
        runtime: refs.config === undefined ? undefined : refs.artifact,
        platform: refs.platform,
        freshnessExpiresAt: new Date(Math.min(refs.freshnessExpiresAt?.getTime() ?? Infinity, authenticated.expiresAt.getTime())),
    });
}, _Verifier_requirePin = function _Verifier_requirePin(repo, project) {
    const p = __classPrivateFieldGet(this, _Verifier_policy, "f");
    if (repo !== "" || project !== "" || p.embedded.configReference !== undefined || p.configAuthorizer !== undefined || p.configKeysPinned || p.configRegistryIDs !== undefined)
        return;
    throw new UsageError("pin names nothing: set repo or project, or configure the verifier's config trust");
}, _Verifier_requiresConfigCollateral = function _Verifier_requiresConfigCollateral() {
    const e = __classPrivateFieldGet(this, _Verifier_policy, "f").embedded;
    return (e.configReference !== undefined ||
        e.runtime !== undefined ||
        e.platform !== undefined ||
        __classPrivateFieldGet(this, _Verifier_policy, "f").configKeysPinned ||
        __classPrivateFieldGet(this, _Verifier_policy, "f").freshnessKeysPinned ||
        __classPrivateFieldGet(this, _Verifier_policy, "f").configAuthorizer !== undefined ||
        __classPrivateFieldGet(this, _Verifier_policy, "f").configRegistryIDs !== undefined);
}, _Verifier_codeReferences = async function _Verifier_codeReferences(doc, repo, now) {
    if (__classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_requiresConfigCollateral).call(this))
        throw new Error(`configured trust requires ${FORMAT_V3}`);
    const codeRef = doc.sigstoreCode();
    const pin = usage(() => parseReference(repo));
    const code = await __classPrivateFieldGet(this, _Verifier_prov, "f").authenticateCode(codeRef.bundle, pin, codeRef.tag, codeRef.digest);
    const platformRef = doc.sigstorePlatform();
    let endorsements;
    try {
        endorsements = await __classPrivateFieldGet(this, _Verifier_prov, "f").authenticatePlatformEndorsements(platformRef.bundle, platformRef.repo, platformRef.tag, platformRef.digest, ARTIFACT_FORMAT);
    }
    catch (err) {
        throw caused(`verifying platform endorsements: ${message(err)}`, err);
    }
    const codeWitnessedAt = await __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_witnessedAt).call(this, doc, FRESHNESS_ID_CODE, "code", code, now);
    const platformWitnessedAt = await __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_witnessedAt).call(this, doc, FRESHNESS_ID_PLATFORM, "platform", endorsements, now);
    return {
        quote: { kind: "legacy", endorsements: endorsements.artifact, sevSnp: code.sevSnp, tdx: code.tdx, shape: code.shape },
        artifact: artifactVerification(code),
        freshnessExpiresAt: freshnessExpiration(__classPrivateFieldGet(this, _Verifier_policy, "f").freshnessMaxAgeMs, codeWitnessedAt, platformWitnessedAt),
    };
}, _Verifier_witnessedAt = 
/** The log time of the freshness witness with the given id, which must endorse `artifact`. */
async function _Verifier_witnessedAt(doc, id, what, artifact, now) {
    try {
        const freshness = doc.freshness(id);
        if (freshness.format !== SIGSTORE_FRESHNESS_V1_FORMAT) {
            throw new Error(`legacy verification requires freshness collateral format ${JSON.stringify(SIGSTORE_FRESHNESS_V1_FORMAT)}`);
        }
        return await authenticateFreshness(__classPrivateFieldGet(this, _Verifier_prov, "f"), freshness.bundle, artifact, now, __classPrivateFieldGet(this, _Verifier_policy, "f").freshnessMaxAgeMs);
    }
    catch (err) {
        throw caused(`verifying ${what} freshness: ${message(err)}`, err);
    }
}, _Verifier_referencePins = function _Verifier_referencePins(ref) {
    let registryIDs = __classPrivateFieldGet(this, _Verifier_policy, "f").configRegistryIDs;
    if (registryIDs === undefined && !__classPrivateFieldGet(this, _Verifier_policy, "f").configKeysPinned)
        registryIDs = [PUBLIC_REGISTRY_ID];
    const pins = { identity: "", revision: "", digest: "", registryIDs };
    if (__classPrivateFieldGet(this, _Verifier_policy, "f").configAuthorizer !== undefined && ref !== "") {
        throw new UsageError("config authorizer cannot authenticate repository or revision pins; enforce them in caller policy");
    }
    let pinned = pins;
    if (ref !== "") {
        const parsed = usage(() => parseReference(ref));
        pinned = { ...pins, identity: "/" + parsed.repo, revision: parsed.tag, digest: parsed.digest };
    }
    const embedded = __classPrivateFieldGet(this, _Verifier_policy, "f").embedded.configReference;
    if (embedded !== undefined) {
        let identity = "";
        let revision = "";
        if (embedded.name !== "")
            ({ identity, revision } = usage(() => parseConfigName(embedded.name)));
        if ((pinned.identity !== "" && pinned.identity !== identity) ||
            (pinned.revision !== "" && pinned.revision !== revision) ||
            (pinned.digest !== "" && pinned.digest !== embedded.digest)) {
            throw new UsageError("embedded config does not match the caller's pins");
        }
    }
    return pinned;
}, _Verifier_configReferences = async function _Verifier_configReferences(doc, project, now) {
    const pins = __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_referencePins).call(this, project);
    // Config identities and revisions are stricter than the repository
    // references legacy collateral accepts, so only config collateral checks
    // them; a pin that can never match is the caller's mistake.
    if (pins.identity !== "")
        usage(() => validateConfigPins({ ...pins, now, maxAgeMs: 0, futureSkewMs: 0 }));
    const { expected, config } = await __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_resolveConfig).call(this, doc, pins, now);
    const digest = decodeLowerHex("config digest", config.digest, 32);
    await __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_authenticateContainers).call(this, doc, config.digest);
    const { manifest, artifact } = await __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_resolveRuntime).call(this, doc, expected, now);
    const { platform, platformArtifact } = await __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_resolvePlatform).call(this, doc, now);
    const runtime = manifest.measurements ?? { formatVersion: 0n };
    return {
        quote: { kind: "config", endorsements: platform, runtime, hash: digest },
        artifact,
        platform: platformArtifact,
        config,
        freshnessExpiresAt: freshnessExpiration(__classPrivateFieldGet(this, _Verifier_policy, "f").freshnessMaxAgeMs, config.approvalTime, platformArtifact.approvalTime, artifact.approvalTime),
    };
}, _Verifier_resolveConfig = 
/** The runtime the config pins, and what established the config. */
async function _Verifier_resolveConfig(doc, pins, now) {
    const embedded = __classPrivateFieldGet(this, _Verifier_policy, "f").embedded.configReference;
    if (embedded !== undefined) {
        return {
            expected: embedded.runtime,
            config: { source: "embedded", name: embedded.name, digest: embedded.digest, reference: "", signingKeyHint: "", registryID: "" },
        };
    }
    const material = doc.configEndorsement();
    const authorizer = __classPrivateFieldGet(this, _Verifier_policy, "f").configAuthorizer;
    if (authorizer !== undefined) {
        const config = material.config ?? new Uint8Array();
        if (config.length === 0 || config.length > MAX_CONFIG_SIZE)
            throw new Error("config size is outside allowed bounds");
        try {
            await authorizer({ ...material, config: config.slice(), ...(material.issuer === undefined ? {} : { issuer: material.issuer.slice() }) });
        }
        catch (err) {
            throw new StepFailure("provenance", `authorizing config: ${message(err)}`, err);
        }
        const digest = toHex(await sha256(config));
        return { expected: configRuntime(config), config: { source: "policy", name: "", digest, reference: "", signingKeyHint: "", registryID: "" } };
    }
    if (material.bundle === undefined)
        throw new Error("unsigned config requires a config authorizer");
    // The document carries the bundle as its source text; parsing it again
    // strictly reproduces the tree the approval verifier works on.
    const bundle = strictParse(utf8(material.bundle));
    const policy = {
        identity: pins.identity,
        revision: pins.revision,
        digest: pins.digest,
        now,
        maxAgeMs: __classPrivateFieldGet(this, _Verifier_policy, "f").freshnessMaxAgeMs,
        futureSkewMs: 0,
        ...(pins.registryIDs === undefined ? {} : { registryIDs: pins.registryIDs }),
    };
    let approved;
    try {
        // An issuer certificate selects the certified path under the registry
        // roots; caller-pinned keys ignore it and verify the key-signed bundle.
        approved =
            material.issuer !== undefined && !__classPrivateFieldGet(this, _Verifier_policy, "f").configKeysPinned
                ? await __classPrivateFieldGet(this, _Verifier_configVerifier, "f").verifyCertified(material.config, bundle, material.issuer, policy)
                : await __classPrivateFieldGet(this, _Verifier_configVerifier, "f").verify(material.config, bundle, policy);
    }
    catch (err) {
        throw caused(`verifying config approval: ${message(err)}`, err);
    }
    if (material.reference !== approved.reference)
        throw new Error("config endorsement reference does not match the verified approval");
    let expected;
    if (approved.runtime !== undefined) {
        expected = approved.runtime;
    }
    else {
        if (material.config === undefined)
            throw new Error("config endorsement without config bytes must pin a runtime");
        expected = configRuntime(material.config);
    }
    return {
        expected,
        config: {
            source: "endorsement",
            name: approved.name,
            digest: approved.digest,
            reference: approved.reference,
            signingKeyHint: approved.signingKeyHint,
            approvalTime: approved.approvalTime,
            registryID: approved.registryID,
            ...(approved.signatureTime === undefined ? {} : { signatureTime: approved.signatureTime }),
        },
    };
}, _Verifier_authenticateContainers = 
/**
 * Authenticates the container builds that the config with the verified
 * `digest` requires. It reads them from config bytes that have that digest:
 * the caller's, or else the document's. Without such bytes there is nothing
 * to check.
 */
async function _Verifier_authenticateContainers(doc, digest) {
    let config = __classPrivateFieldGet(this, _Verifier_policy, "f").embedded.configReference?.bytes;
    if (config === undefined) {
        try {
            config = doc.configEndorsement().config;
        }
        catch {
            return;
        }
        if (config === undefined || config.length === 0 || toHex(await sha256(config)) !== digest)
            return;
    }
    await authenticateContainers(__classPrivateFieldGet(this, _Verifier_prov, "f"), config, (imageDigest) => doc.containerProvenance(imageDigest));
}, _Verifier_resolveRuntime = async function _Verifier_resolveRuntime(doc, expected, now) {
    const embedded = __classPrivateFieldGet(this, _Verifier_policy, "f").embedded.runtime;
    if (embedded !== undefined) {
        const manifest = await parseManifest(embedded, expected);
        return {
            manifest,
            artifact: { source: "embedded", repo: expected.repo, tag: semver.canonical(expected.tag), digest: expected.digest, name: "", commit: "" },
        };
    }
    const material = doc.runtime();
    const authenticated = await authenticateRuntime(__classPrivateFieldGet(this, _Verifier_prov, "f"), material, expected);
    const approvedAt = await __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_approvedAt).call(this, doc, FRESHNESS_ID_RUNTIME, KIND_RUNTIME, "runtime", authenticated, now);
    return { manifest: authenticated.manifest, artifact: artifactVerification(authenticated, approvedAt) };
}, _Verifier_resolvePlatform = async function _Verifier_resolvePlatform(doc, now) {
    const embedded = __classPrivateFieldGet(this, _Verifier_policy, "f").embedded.platform;
    if (embedded !== undefined) {
        return {
            platform: parseArtifact(embedded),
            platformArtifact: { source: "embedded", repo: "", tag: "", digest: toHex(await sha256(embedded)), name: "", commit: "" },
        };
    }
    const material = doc.configPlatform();
    const platform = await __classPrivateFieldGet(this, _Verifier_prov, "f").authenticatePlatformEndorsements(material.bundle, material.repo, material.tag, material.digest, ARTIFACT_FORMAT_V2);
    if (platform.subjectName !== PLATFORM_ARTIFACT_NAME)
        throw new Error("config verification requires its dedicated platform endorsement artifact");
    const approvedAt = await __classPrivateFieldGet(this, _Verifier_instances, "m", _Verifier_approvedAt).call(this, doc, FRESHNESS_ID_PLATFORM, KIND_PLATFORM, "platform", platform, now);
    return { platform: platform.artifact, platformArtifact: artifactVerification(platform, approvedAt) };
}, _Verifier_approvedAt = 
/** The approval time of the artifact-freshness approval with the given id, which must cover `artifact`. */
async function _Verifier_approvedAt(doc, id, kind, what, artifact, now) {
    try {
        const material = doc.freshness(id);
        if (material.format !== ARTIFACT_FRESHNESS_V1_FORMAT)
            throw new Error("config verification requires Tinfoil artifact freshness approvals");
        const approved = await __classPrivateFieldGet(this, _Verifier_freshnessVerifier, "f").verify(material.bundle, {
            artifact: { kind, repo: artifact.repo, tag: artifact.tag, name: artifact.subjectName, digest: artifact.digest },
            now,
            maxAgeMs: __classPrivateFieldGet(this, _Verifier_policy, "f").freshnessMaxAgeMs,
            futureSkewMs: 0,
        });
        return approved.approvalTime;
    }
    catch (err) {
        throw caused(`verifying ${what} freshness: ${message(err)}`, err);
    }
};
(() => {
    construct = (parts) => new Verifier(BUILT_HERE, parts);
})();
/** Validates the config trust and the policy, resolves the trust material and assembles the verifier. */
async function assemble(config, policy, roots) {
    const prov = roots.sigstore ? await ProvenanceClient.fromJSON(roots.sigstore) : await ProvenanceClient.default();
    if (policy !== undefined && (typeof policy !== "object" || policy === null))
        throw new UsageError("policy must be an object");
    const pinnedRegisters = policy?.pinnedRegisters === undefined ? undefined : validPins(policy.pinnedRegisters);
    const freshnessMaxAgeMs = freshnessBound(policy?.freshnessMaxAgeMs);
    // The artifacts come first, so that an embedded config can check an embedded runtime against itself.
    const artifacts = await artifactTrustOf(policy?.artifacts);
    const trust = await configTrustOf(config, artifacts.runtime);
    const publicKeys = await publicSigningKeys();
    // Without caller-pinned config keys, the public keys are the registry
    // roots as well: they issue the signing certificates of certified approvals.
    const registryKeys = roots.registryRoots === undefined ? publicKeys : await keysOf("registry roots", roots.registryRoots);
    const configVerifier = trust.configKeys === undefined ? new ConfigVerifier(prov.root, registryKeys, registryKeys) : new ConfigVerifier(prov.root, trust.configKeys);
    const freshnessVerifier = new FreshnessVerifier(prov.root, artifacts.freshnessKeys ?? publicKeys);
    const settings = {
        embedded: {
            ...(trust.configReference === undefined ? {} : { configReference: trust.configReference }),
            ...(artifacts.runtime === undefined ? {} : { runtime: artifacts.runtime }),
            ...(artifacts.platform === undefined ? {} : { platform: artifacts.platform }),
        },
        pinnedRegisters,
        freshnessMaxAgeMs,
        configAuthorizer: trust.configAuthorizer,
        configRegistryIDs: trust.configRegistryIDs,
        configKeysPinned: trust.configKeys !== undefined,
        freshnessKeysPinned: artifacts.freshnessKeys !== undefined,
    };
    return construct({ policy: settings, prov, configVerifier, freshnessVerifier, roots: { amd: roots.amd, intel: roots.intel } });
}
/**
 * @internal Validates the config trust and the policy and assembles the
 * verifier under `roots`, where an absent root selects the embedded
 * production anchor; any failure is a UsageError. {@link Verifier.create} is
 * this with no roots injected. Not exported from the package entry.
 */
export async function buildVerifier(config, policy, roots) {
    try {
        return await assemble(config, policy, roots);
    }
    catch (err) {
        if (err instanceof UsageError)
            throw err;
        throw new UsageError(message(err), { cause: err });
    }
}
/** Validates and copies `artifacts`; undefined selects the endorsed artifacts under Tinfoil's keys. */
async function artifactTrustOf(artifacts) {
    if (artifacts === undefined)
        return {};
    switch (kindOf(artifacts, "artifact trust")) {
        case "endorsedArtifacts": {
            const a = artifacts;
            return a.freshnessKeys === undefined ? {} : { freshnessKeys: await keysOf("freshness signing keys", a.freshnessKeys) };
        }
        case "embeddedArtifacts": {
            const a = artifacts;
            const runtime = optionalBytes("embedded runtime", a.runtime);
            const platform = optionalBytes("embedded platform", a.platform);
            if (runtime === undefined && platform === undefined)
                throw new UsageError("embedded artifacts must contain a runtime or a platform");
            if (runtime !== undefined && platform !== undefined && a.freshnessKeys !== undefined) {
                throw new UsageError("freshness signing keys have no endorsed artifact to verify");
            }
            const freshnessKeys = a.freshnessKeys === undefined ? undefined : await keysOf("freshness signing keys", a.freshnessKeys);
            if (runtime !== undefined)
                decodeManifest(runtime);
            if (platform !== undefined && parseArtifact(platform).format !== ARTIFACT_FORMAT_V2) {
                throw new UsageError("embedded platform requires platform-endorsements/v2");
            }
            return {
                ...(freshnessKeys === undefined ? {} : { freshnessKeys }),
                ...(runtime === undefined ? {} : { runtime }),
                ...(platform === undefined ? {} : { platform }),
            };
        }
        default:
            throw new UsageError(`artifact trust must have kind "endorsedArtifacts" or "embeddedArtifacts", not ${describeKind(artifacts)}`);
    }
}
/**
 * Validates and copies `config`; undefined selects the public registry. An
 * embedded config is checked against `embeddedRuntime`, the caller's own
 * runtime manifest when it embeds one: both come from the caller, so a
 * manifest that the config doesn't pin is rejected here rather than at
 * verification.
 */
async function configTrustOf(config, embeddedRuntime) {
    if (config === undefined)
        return {};
    switch (kindOf(config, "config trust")) {
        case "registries":
            return { configRegistryIDs: usage(() => registryIDsOf(config.ids)) };
        case "configSigningKeys":
            return { configKeys: await keysOf("config signing keys", config.keys) };
        case "configAuthorizer": {
            const authorize = config.authorize;
            if (typeof authorize !== "function")
                throw new UsageError("config authorizer must be a function");
            return { configAuthorizer: authorize };
        }
        case "embeddedConfig":
        case "embeddedConfigReference": {
            const reference = await configReferenceOf(config);
            if (reference.name !== "")
                usage(() => parseConfigName(reference.name));
            usage(() => decodeLowerHex("config digest", reference.digest, 32));
            usage(() => validateRuntimeReference(reference.runtime));
            if (embeddedRuntime !== undefined)
                await parseManifest(embeddedRuntime, reference.runtime);
            return { configReference: reference };
        }
        default:
            throw new UsageError(`config trust must have kind "registries", "configSigningKeys", "configAuthorizer", "embeddedConfig" or "embeddedConfigReference", not ${describeKind(config)}`);
    }
}
/** The `kind` of a sum-type value that untyped code may have passed as anything; a non-object is a UsageError. */
function kindOf(value, what) {
    if (typeof value !== "object" || value === null)
        throw new UsageError(`${what} must be an object with a kind`);
    return value.kind;
}
/** How an unknown `kind` is named in an error. */
function describeKind(value) {
    const kind = value.kind;
    if (kind === undefined)
        return "a value without one";
    if (typeof kind === "string")
        return JSON.stringify(kind);
    if (typeof kind === "number" || typeof kind === "boolean" || typeof kind === "bigint" || kind === null)
        return String(kind);
    return `a ${typeof kind}`;
}
/** A copy of caller-supplied bytes, or undefined when they are absent; anything but a Uint8Array is a UsageError. */
function optionalBytes(what, bytes) {
    if (bytes === undefined)
        return undefined;
    if (!(bytes instanceof Uint8Array))
        throw new UsageError(`${what} must be a Uint8Array`);
    return bytes.slice();
}
/** The parts of `pin`, "" when unset. A bare string is refused, not read as an empty pin. */
function pinOf(pin) {
    if (typeof pin !== "object" || pin === null)
        throw new UsageError("pin must be an object with a repo, a project, or both");
    const { repo = "", project = "" } = pin;
    if (typeof repo !== "string" || typeof project !== "string")
        throw new UsageError("pin repo and project must be strings");
    return { repo, project };
}
/** Validates and copies the caller's registry ID list: the exact accepted set. */
function registryIDsOf(registryIDs) {
    if (!Array.isArray(registryIDs) || registryIDs.some((s) => typeof s !== "string"))
        throw new Error("config registry IDs must be a list of strings");
    validateRegistryIDs(registryIDs);
    return [...registryIDs];
}
/**
 * A step's rejection of the document at `layer`, which `verifyV3At` reports
 * as a {@link VerificationError} with the same message and cause once the
 * report is complete.
 */
class StepFailure extends Error {
    constructor(layer, message, cause) {
        super(message);
        this.layer = layer;
        this.cause = cause;
    }
}
/**
 * Runs one pipeline step; an error that is not already classified is
 * attributed to `layer`. That includes the verifier's own failures inside
 * the step, so the pipeline fails closed: a document is rejected rather
 * than accepted by an error, and the underlying error stays as `cause`.
 */
async function at(layer, step) {
    try {
        return await step();
    }
    catch (err) {
        if (err instanceof VerifyError || err instanceof StepFailure)
            throw err;
        throw new StepFailure(layer, message(err), err);
    }
}
/**
 * Whether the caller embedded every reference value in the verifier, so
 * that provenance authenticated nothing: the config, the runtime and the
 * platform.
 */
function embedded(refs) {
    return refs.config?.source === "embedded" && refs.artifact.source === "embedded" && refs.platform?.source === "embedded";
}
/** Runs a caller-input check; its failure is a UsageError. */
function usage(check) {
    try {
        return check();
    }
    catch (err) {
        if (err instanceof VerifyError)
            throw err;
        throw new UsageError(message(err), { cause: err });
    }
}
function artifactVerification(artifact, approvalTime) {
    return {
        source: "endorsement",
        repo: artifact.repo,
        tag: artifact.tag,
        digest: artifact.digest,
        name: artifact.subjectName,
        commit: artifact.commit,
        ...(approvalTime === undefined ? {} : { approvalTime }),
    };
}
/** The earliest of the given times plus the window; undefined when none is set. */
function freshnessExpiration(maxAgeMs, ...times) {
    let first;
    for (const t of times) {
        if (t !== undefined && (first === undefined || t.getTime() < first.getTime()))
            first = t;
    }
    return first === undefined ? undefined : new Date(first.getTime() + maxAgeMs);
}
function validPins(pins) {
    const registers = pins.platform === "sev-snp" ? [pins.launch] : pins.platform === "tdx" ? [pins.mrtd, pins.rtmr0, pins.rtmr1, pins.rtmr2, pins.rtmr3] : [];
    if (registers.length === 0)
        throw new UsageError("pinned registers must be an SEV-SNP or TDX expectation");
    for (const r of registers) {
        if (r !== undefined && !(r instanceof Uint8Array && r.length === REGISTER_SIZE)) {
            throw new UsageError(`pinned registers must be ${REGISTER_SIZE} bytes each`);
        }
    }
    return cloneExpected(pins);
}
function freshnessBound(maxAgeMs) {
    if (maxAgeMs === undefined || maxAgeMs === 0)
        return MAX_FRESHNESS_AGE_MS;
    if (!Number.isFinite(maxAgeMs) || maxAgeMs < 0)
        throw new UsageError("freshness maximum age must be a finite, non-negative number");
    return maxAgeMs;
}
async function keysOf(what, pems) {
    if (!Array.isArray(pems) || pems.some((pem) => typeof pem !== "string"))
        throw new UsageError(`${what} must be a list of PEM strings`);
    if (pems.length === 0)
        throw new UsageError(`${what} must not be empty`);
    try {
        return await pinnedKeys(pems);
    }
    catch (err) {
        throw new UsageError(`${what}: ${message(err)}`, { cause: err });
    }
}
/**
 * The config reference that an embedded config settles to: derived from its
 * bytes, or a copy of the caller's digest and runtime pin.
 */
async function configReferenceOf(config) {
    if (config.kind === "embeddedConfig") {
        const { name, bytes } = config;
        if (!(bytes instanceof Uint8Array))
            throw new UsageError("embedded config bytes must be a Uint8Array");
        if (name !== undefined && typeof name !== "string")
            throw new UsageError("embedded config name must be a string");
        // Copied once so the digest and the runtime pin come from the same bytes, whatever the caller does to its buffer meanwhile.
        const copy = bytes.slice();
        return { name: name ?? "", digest: toHex(await sha256(copy)), runtime: usage(() => configRuntime(copy)), bytes: copy };
    }
    return usage(() => referenceCopyOf(config));
}
/** A copy of the caller's config reference with every field a string; validation follows. */
function referenceCopyOf(ref) {
    const name = ref.name ?? "";
    const runtime = ref.runtime;
    if (typeof name !== "string" ||
        typeof ref.digest !== "string" ||
        typeof runtime !== "object" ||
        runtime === null ||
        typeof runtime.repo !== "string" ||
        typeof runtime.tag !== "string" ||
        typeof runtime.digest !== "string") {
        throw new Error("embedded config reference requires a string name, digest and runtime reference");
    }
    return { name, digest: ref.digest, runtime: { repo: runtime.repo, tag: runtime.tag, digest: runtime.digest } };
}
function message(err) {
    return err instanceof Error ? err.message : String(err);
}
/** A plain error with `message` whose `cause` is `err`, for a step that rewords a failure and must not lose it. */
function caused(message, err) {
    const wrapped = new Error(message);
    wrapped.cause = err;
    return wrapped;
}
