// Modified by r0, 2026
import { CRYPTO_MATERIAL_ID_HPKE, CRYPTO_MATERIAL_ID_HPKE_PQ, CRYPTO_MATERIAL_ID_TLS, KEY_MLKEM768_X25519_HPKE_V1_FORMAT, KEY_SPKI_FP_SHA256_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT, } from "./document/document.js";
import { UsageError } from "./errors.js";
import { cloneExpected, cloneMeasurement, registerHex } from "./measurement.js";
/** Only this module holds the token the constructor requires, so untyped code that calls it is refused. */
const BUILT_HERE = Symbol("VerifiedFacts");
/** Calls the private constructor; the class assigns it, as the only place the constructor can be called. */
let construct;
/**
 * The facts proven by verifying an attestation document, including the
 * channel keys that a caller binds its traffic to: the `verifiedFacts` of
 * the {@link VerificationReport} of a document that the verifier accepted.
 * They are the only source of channel keys. Only the verifier creates them:
 * the constructor is private, so type-checked code cannot construct them,
 * and a call from untyped code is refused at runtime by a token that only
 * this module holds. Every fact is a `readonly` property
 * whose value is fixed at construction: the instance and every nested
 * object and array are frozen, so a property always yields the same
 * reference and nothing on it can be reassigned. Register bytes
 * (`Uint8Array`) and `Date` values have no frozen form in the language; they
 * are shared as stored and must not be mutated. `toJSON()` gives the facts
 * in the JSON form that every Tinfoil SDK exports, for display and
 * transport; that JSON authorizes nothing.
 */
export class VerifiedFacts {
    constructor(token, fields) {
        if (token !== BUILT_HERE)
            throw new UsageError("verified facts come from a verifier: verify a document to get them");
        this.codeDigest = fields.codeDigest;
        this.codeTag = fields.codeTag;
        this.configRepo = fields.configRepo;
        this.codeMeasurement = freezeDeep(cloneExpected(fields.codeMeasurement));
        this.enclaveMeasurement = freezeDeep(cloneMeasurement(fields.enclaveMeasurement));
        this.cryptoMaterial = freezeDeep(fields.cryptoMaterial.map((i) => ({ ...i })));
        this.config = fields.config && freezeDeep(copyConfig(fields.config));
        this.runtime = fields.runtime && freezeDeep(copyArtifact(fields.runtime));
        this.platform = fields.platform && freezeDeep(copyArtifact(fields.platform));
        this.freshnessExpiresAt = copyDate(fields.freshnessExpiresAt);
        Object.freeze(this);
    }
    /** The data of the endorsed item with the given id and format, or undefined. */
    cryptoMaterialData(id, format) {
        return cryptoMaterialData(this.cryptoMaterial, id, format);
    }
    /** The endorsed TLS SPKI fingerprint, or undefined if the document endorses none in that format. */
    get tlsPublicKeyFP() {
        return this.cryptoMaterialData(CRYPTO_MATERIAL_ID_TLS, KEY_SPKI_FP_SHA256_V1_FORMAT);
    }
    /**
     * The endorsed HPKE public key in lowercase hex, or undefined if the
     * document endorses none in a known HPKE key format. The key is in the
     * format that {@link hpkePublicKeyFormat} names: a 32-byte X25519 key, or
     * a 1216-byte MLKEM768-X25519 key.
     */
    get hpkePublicKey() {
        return hpkeKeyItem(this.cryptoMaterial)?.data;
    }
    /**
     * The format of {@link hpkePublicKey}, which names the KEM that bodies are
     * sealed with: {@link KEY_X25519_HPKE_V1_FORMAT} or
     * {@link KEY_MLKEM768_X25519_HPKE_V1_FORMAT}. Undefined when
     * {@link hpkePublicKey} is.
     */
    get hpkePublicKeyFormat() {
        return hpkeKeyItem(this.cryptoMaterial)?.format;
    }
    /**
     * The endorsed `hpke-pq` key in lowercase hex: a 1216-byte
     * MLKEM768-X25519 key, which a client that implements MLKEM768-X25519
     * prefers to {@link hpkePublicKey}. Undefined if the document endorses
     * none in the {@link KEY_MLKEM768_X25519_HPKE_V1_FORMAT} format.
     */
    get hpkePQPublicKey() {
        return hpkePQKeyItem(this.cryptoMaterial)?.data;
    }
    /**
     * The facts as the `verified_facts` object of the report's JSON form, the
     * form that every Tinfoil SDK exports, so that `JSON.stringify(facts)`
     * writes it: snake_case members, registers and digests as lowercase hex,
     * times as RFC 3339 strings in UTC, and facts that were not established
     * left out. A code measurement holds only the registers that the release
     * fixes, and is left out when it fixes none.
     *
     * The JSON is for display and transport, and it authorizes nothing: this
     * package reads nothing back from it, and a holder of the JSON can't tell
     * whether a verifier wrote it. Bind a channel only to the keys of facts
     * that a verification returned.
     */
    toJSON() {
        const code = codeMeasurementJSON(this.codeMeasurement);
        return {
            config_repo: this.configRepo,
            code_digest: this.codeDigest,
            ...stringJSON("code_tag", this.codeTag),
            ...(code === undefined ? {} : { code_measurement: code }),
            enclave_measurement: measurementJSON(this.enclaveMeasurement),
            ...(this.config === undefined ? {} : { config: configJSON(this.config) }),
            ...(this.runtime === undefined ? {} : { runtime: artifactJSON(this.runtime) }),
            ...(this.platform === undefined ? {} : { platform: artifactJSON(this.platform) }),
            crypto_material: this.cryptoMaterial.map((i) => ({ id: i.id, format: i.format, data: i.data })),
            ...timeJSON("freshness_expires_at", this.freshnessExpiresAt),
        };
    }
}
(() => {
    construct = (fields) => new VerifiedFacts(BUILT_HERE, fields);
})();
/** @internal The facts that the verifier proved, as a {@link VerifiedFacts}; the verifier is its only caller. */
export function verifiedFactsOf(fields) {
    return construct(fields);
}
/** @internal A copy of `v` that shares no register bytes or dates with it. */
export function copyVerifiedFacts(v) {
    // The constructor copies every field that it is given.
    return construct(v);
}
/** The data of the first item with the given id and format, or undefined. */
export function cryptoMaterialData(items, id, format) {
    return items.find((i) => i.id === id && i.format === format)?.data;
}
/** The HPKE key formats that a document's `hpke` item may carry. */
const HPKE_KEY_FORMATS = [KEY_X25519_HPKE_V1_FORMAT, KEY_MLKEM768_X25519_HPKE_V1_FORMAT];
/** @internal The `hpke` item of `items` when its key is in a known HPKE key format, or undefined. */
export function hpkeKeyItem(items) {
    return items.find((i) => i.id === CRYPTO_MATERIAL_ID_HPKE && HPKE_KEY_FORMATS.includes(i.format));
}
/** @internal The `hpke-pq` item of `items` when its key is in the MLKEM768-X25519 format, or undefined. */
export function hpkePQKeyItem(items) {
    return items.find((i) => i.id === CRYPTO_MATERIAL_ID_HPKE_PQ && i.format === KEY_MLKEM768_X25519_HPKE_V1_FORMAT);
}
/** @internal Freezes a plain object or array and everything reachable through it; byte views and dates are left as they are. */
export function freezeDeep(value) {
    if (value === null || typeof value !== "object" || ArrayBuffer.isView(value) || value instanceof Date)
        return value;
    for (const nested of Object.values(value))
        freezeDeep(nested);
    return Object.freeze(value);
}
/** @internal */
export function copyConfig(c) {
    return {
        ...c,
        ...(c.approvalTime === undefined ? {} : { approvalTime: copyDate(c.approvalTime) }),
        ...(c.signatureTime === undefined ? {} : { signatureTime: copyDate(c.signatureTime) }),
    };
}
/** @internal */
export function copyArtifact(a) {
    return { ...a, ...(a.approvalTime === undefined ? {} : { approvalTime: copyDate(a.approvalTime) }) };
}
/** @internal */
export function copyDate(d) {
    return d === undefined ? undefined : new Date(d.getTime());
}
/** @internal A measurement or expectation in the report's JSON form; an unset register is left out. */
export function measurementJSON(m) {
    switch (m.platform) {
        case "sev-snp":
            return { platform: "sev-snp", ...hexJSON("launch", m.launch) };
        case "tdx":
            return {
                platform: "tdx",
                ...hexJSON("mrtd", m.mrtd),
                ...hexJSON("rtmr0", m.rtmr0),
                ...hexJSON("rtmr1", m.rtmr1),
                ...hexJSON("rtmr2", m.rtmr2),
                ...hexJSON("rtmr3", m.rtmr3),
            };
    }
}
/** @internal A code measurement in the report's JSON form, or undefined when it holds no register, so that it is left out. */
export function codeMeasurementJSON(e) {
    const out = measurementJSON(e);
    return Object.keys(out).length > 1 ? out : undefined;
}
/** @internal */
export function configJSON(c) {
    return {
        source: c.source,
        ...stringJSON("name", c.name),
        digest: c.digest,
        ...stringJSON("reference", c.reference),
        ...stringJSON("signing_key_hint", c.signingKeyHint),
        ...timeJSON("approval_time", c.approvalTime),
        ...stringJSON("registry_id", c.registryID),
        ...timeJSON("signature_time", c.signatureTime),
    };
}
/** @internal */
export function artifactJSON(a) {
    return {
        source: a.source,
        ...stringJSON("repo", a.repo),
        ...stringJSON("tag", a.tag),
        digest: a.digest,
        ...stringJSON("name", a.name),
        ...stringJSON("commit", a.commit),
        ...timeJSON("approval_time", a.approvalTime),
    };
}
/** `{ [key]: hex }` for a set register, `{}` for an unset one. */
function hexJSON(key, r) {
    return r === undefined ? {} : { [key]: registerHex(r) };
}
/** @internal `{ [key]: s }` for a non-empty string, `{}` for an empty or absent one, since the JSON form never holds "". */
export function stringJSON(key, s) {
    return s === undefined || s === "" ? {} : { [key]: s };
}
/** @internal An instant as an RFC 3339 string in UTC, without a fraction when it falls on a whole second. */
export function rfc3339(d) {
    return d.toISOString().replace(/\.000Z$/, "Z");
}
/** @internal `{ [key]: time }` for a set time, `{}` for an unset one. */
export function timeJSON(key, d) {
    return d === undefined ? {} : { [key]: rfc3339(d) };
}
