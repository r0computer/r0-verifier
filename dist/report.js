// Modified by r0, 2026
var __classPrivateFieldGet = (this && this.__classPrivateFieldGet) || function (receiver, state, kind, f) {
    if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a getter");
    if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot read private member from an object whose class did not declare it");
    return kind === "m" ? f : kind === "a" ? f.call(receiver) : f ? f.value : state.get(receiver);
};
var _ReportBuilder_steps;
/**
 * The verification report: the steps that a verification ran, and the facts
 * that it established. The verifier returns one for a document that it
 * accepts, and a {@link VerificationError} carries one for a document that
 * it rejects, so that a caller can show what happened either way.
 */
import { CRYPTO_MATERIAL_ID_TLS, KEY_SPKI_FP_SHA256_V1_FORMAT } from "./document/document.js";
import { UsageError } from "./errors.js";
import { fromHex, sha256, toHex } from "./internal/bytes.js";
import { cloneExpected, cloneMeasurement } from "./measurement.js";
import { artifactJSON, codeMeasurementJSON, configJSON, copyArtifact, copyConfig, copyVerifiedFacts, cryptoMaterialData, freezeDeep, hpkeKeyItem, hpkePQKeyItem, measurementJSON, rfc3339, stringJSON, } from "./verification.js";
/**
 * The version of the report's JSON form, which {@link VerificationReportJSON}
 * carries as `schema_version`. Adding a member keeps the version; removing
 * or renaming one, or changing its type or its meaning, bumps it.
 */
export const REPORT_SCHEMA_VERSION = 1;
/** Only this module holds the token that the constructor requires, so that untyped code that calls it is refused. */
const BUILT_HERE = Symbol("VerificationReport");
/** Calls the private constructor; the class assigns it, as the only place that the constructor can be called. */
let construct;
/**
 * One verification of an attestation document, step by step, and what the
 * steps established. `verifyV3` returns one for a document that it accepts,
 * whose `verifiedFacts` are set and none of whose steps failed; a
 * {@link VerificationError} carries one for a document that it rejects, in
 * which one step failed and `partialFacts` are set. A report authorizes
 * nothing: only the channel keys in `verifiedFacts` may be bound to.
 *
 * A report is plain data. It and everything nested in it are frozen, except
 * register bytes (`Uint8Array`) and `Date` values, which have no frozen form
 * in the language and must not be mutated; {@link clone} gives a copy that
 * shares neither. Only the verifier creates a report: the constructor is
 * private. Its data properties survive a structured clone, such as
 * `postMessage`, as a plain object, and `toJSON()` gives the report in the
 * JSON form that every Tinfoil SDK exports, for display and transport.
 */
export class VerificationReport {
    constructor(token, fields) {
        if (token !== BUILT_HERE)
            throw new UsageError("a verification report comes from a verifier: verify a document to get one");
        if ((fields.verifiedFacts === undefined) === (fields.partialFacts === undefined)) {
            throw new UsageError("a verification report holds either verified facts or partial facts");
        }
        this.steps = freezeDeep(fields.steps.map((s) => ({ layer: s.layer, status: s.status, message: s.message })));
        if (fields.verifiedFacts !== undefined)
            this.verifiedFacts = fields.verifiedFacts;
        if (fields.partialFacts !== undefined)
            this.partialFacts = freezeDeep(copyPartial(fields.partialFacts));
        const host = fields.metadata.host;
        this.metadata = freezeDeep({ verifier: { ...fields.metadata.verifier }, verifiedAt: new Date(fields.metadata.verifiedAt.getTime()), ...(host === undefined || host === "" ? {} : { host }) });
        Object.freeze(this);
    }
    /** The step that failed, or undefined when none did. */
    failedStep() {
        return this.steps.find((s) => s.status === "failed");
    }
    /** A copy of the report that shares nothing with it, register bytes and dates included. */
    clone() {
        return copyReport(this, this.metadata);
    }
    /**
     * A copy of the report, as {@link clone} makes it, whose
     * `metadata.host` is `host`, the host with an optional port that the
     * document was fetched from; "" leaves the host out. The verifier doesn't
     * know where a document came from, so its reports have no host, and the
     * clients set it on every report that they hand out. The host is not
     * attested: it proves nothing about the enclave.
     */
    withHost(host) {
        if (typeof host !== "string")
            throw new UsageError("a report's host must be a string");
        const { verifier, verifiedAt } = this.metadata;
        return copyReport(this, { verifier, verifiedAt, ...(host === "" ? {} : { host }) });
    }
    /**
     * The report in the JSON form that every Tinfoil SDK exports, so that
     * `JSON.stringify(report)` writes it and a consumer reads the report of
     * any SDK in the same way. {@link VerificationReportJSON} describes the
     * form.
     *
     * The JSON is for display and transport, and it authorizes nothing: this
     * package reads nothing back from it, and a holder of the JSON can't tell
     * whether a verifier wrote it. Bind a channel only to the keys of the
     * {@link VerifiedFacts} that a verification returned.
     */
    toJSON() {
        return {
            schema_version: REPORT_SCHEMA_VERSION,
            steps: this.steps.map((s) => ({ layer: s.layer, status: s.status, ...stringJSON("message", s.message) })),
            ...(this.verifiedFacts === undefined ? {} : { verified_facts: this.verifiedFacts.toJSON() }),
            ...(this.partialFacts === undefined ? {} : { partial_facts: partialJSON(this.partialFacts) }),
            metadata: {
                verified_at: rfc3339(this.metadata.verifiedAt),
                ...(this.metadata.verifier.name === "" || this.metadata.verifier.version === "" ? {} : { verifier: { name: this.metadata.verifier.name, version: this.metadata.verifier.version } }),
                ...stringJSON("host", this.metadata.host),
            },
        };
    }
}
(() => {
    construct = (fields) => new VerificationReport(BUILT_HERE, fields);
})();
/**
 * The fingerprint that {@link MeasuredFacts.hpkePublicKeyFP} reports for
 * `key`, an HPKE public key in lowercase hex as a document endorses it and
 * {@link VerifiedFacts.hpkePublicKey} returns it: the lowercase-hex SHA-256
 * of the key's bytes. Undefined if `key` is empty or not lowercase hex.
 */
export async function hpkePublicKeyFP(key) {
    let raw;
    try {
        raw = fromHex(key);
    }
    catch {
        return undefined;
    }
    if (raw.length === 0)
        return undefined;
    return toHex(await sha256(raw));
}
/** A copy of `report` that shares nothing with it, with `metadata` in place of its own. */
function copyReport(report, metadata) {
    return construct({
        steps: report.steps,
        ...(report.verifiedFacts === undefined ? {} : { verifiedFacts: copyVerifiedFacts(report.verifiedFacts) }),
        ...(report.partialFacts === undefined ? {} : { partialFacts: report.partialFacts }),
        metadata,
    });
}
function copyPartial(p) {
    return {
        ...(p.expected === undefined ? {} : { expected: copyExpected(p.expected) }),
        ...(p.measured === undefined ? {} : { measured: copyMeasured(p.measured) }),
    };
}
function copyExpected(e) {
    return {
        configRepo: e.configRepo,
        artifact: copyArtifact(e.artifact),
        ...(e.config === undefined ? {} : { config: copyConfig(e.config) }),
        ...(e.platform === undefined ? {} : { platform: copyArtifact(e.platform) }),
        ...(e.codeMeasurement === undefined ? {} : { codeMeasurement: cloneExpected(e.codeMeasurement) }),
        ...(e.measurement === undefined ? {} : { measurement: cloneMeasurement(e.measurement) }),
    };
}
function copyMeasured(m) {
    return {
        ...(m.cpu === undefined ? {} : { cpu: { measurement: cloneMeasurement(m.cpu.measurement) } }),
        ...(m.tlsPublicKeyFP === undefined ? {} : { tlsPublicKeyFP: m.tlsPublicKeyFP }),
        ...(m.hpkePublicKeyFP === undefined ? {} : { hpkePublicKeyFP: m.hpkePublicKeyFP }),
        ...(m.hpkePQPublicKeyFP === undefined ? {} : { hpkePQPublicKeyFP: m.hpkePQPublicKeyFP }),
    };
}
function partialJSON(p) {
    const e = p.expected;
    const m = p.measured;
    const code = e?.codeMeasurement === undefined ? undefined : codeMeasurementJSON(e.codeMeasurement);
    return {
        ...(e === undefined
            ? {}
            : {
                expected: {
                    config_repo: e.configRepo,
                    artifact: artifactJSON(e.artifact),
                    ...(e.config === undefined ? {} : { config: configJSON(e.config) }),
                    ...(e.platform === undefined ? {} : { platform: artifactJSON(e.platform) }),
                    ...(code === undefined ? {} : { code_measurement: code }),
                    ...(e.measurement === undefined ? {} : { measurement: measurementJSON(e.measurement) }),
                },
            }),
        ...(m === undefined
            ? {}
            : {
                measured: {
                    ...(m.cpu === undefined ? {} : { cpu_measurement: measurementJSON(m.cpu.measurement) }),
                    ...stringJSON("tls_public_key_fp", m.tlsPublicKeyFP),
                    ...stringJSON("hpke_public_key_fp", m.hpkePublicKeyFP),
                    ...stringJSON("hpke_pq_public_key_fp", m.hpkePQPublicKeyFP),
                },
            }),
    };
}
/** The verification layers, in the order that they run. */
const LAYERS = ["envelope", "provenance", "quote", "policy"];
/**
 * @internal Records each step of a verification as the verifier runs it,
 * and the facts that each step establishes, from values that the verifier
 * already computes.
 */
export class ReportBuilder {
    constructor() {
        _ReportBuilder_steps.set(this, LAYERS.map((layer) => ({ layer, status: "not_run", message: "" })));
    }
    set(layer, status, message) {
        for (const step of __classPrivateFieldGet(this, _ReportBuilder_steps, "f")) {
            if (step.layer === layer) {
                step.status = status;
                step.message = message;
            }
        }
    }
    passed(layer) {
        this.set(layer, "passed", "");
    }
    /** The report of a verification that every step accepted. */
    passedAll(verifiedFacts, metadata) {
        return construct({ steps: __classPrivateFieldGet(this, _ReportBuilder_steps, "f"), verifiedFacts, metadata });
    }
    /** The report of a verification that `layer` rejected with `message`. */
    failed(layer, message, metadata) {
        this.set(layer, "failed", message);
        return construct({
            steps: __classPrivateFieldGet(this, _ReportBuilder_steps, "f"),
            partialFacts: {
                ...(this.expected === undefined ? {} : { expected: this.expected }),
                ...(this.measured === undefined ? {} : { measured: this.measured }),
            },
            metadata,
        });
    }
}
_ReportBuilder_steps = new WeakMap();
/**
 * @internal The key fingerprints that `items` endorse. The envelope checked
 * only that the document is consistent with itself, so they stay
 * unverified until the policy step binds them.
 */
export async function measuredKeys(items) {
    const measured = {};
    const tls = cryptoMaterialData(items, CRYPTO_MATERIAL_ID_TLS, KEY_SPKI_FP_SHA256_V1_FORMAT);
    if (tls !== undefined)
        measured.tlsPublicKeyFP = tls;
    const hpke = hpkeKeyItem(items)?.data;
    const fp = hpke === undefined ? undefined : await hpkePublicKeyFP(hpke);
    if (fp !== undefined)
        measured.hpkePublicKeyFP = fp;
    const pq = hpkePQKeyItem(items)?.data;
    const pqFP = pq === undefined ? undefined : await hpkePublicKeyFP(pq);
    if (pqFP !== undefined)
        measured.hpkePQPublicKeyFP = pqFP;
    return measured;
}
