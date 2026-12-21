// Modified by r0, 2026
import { type CryptoMaterialItem } from "./document/document.js";
import { type Expected, type Measurement } from "./measurement.js";
/** Where a reference value came from: a verified endorsement, caller-embedded references, or caller policy. */
export type ReferenceSource = "endorsement" | "embedded" | "policy";
/** The verified config of a config-based document. */
export interface ConfigVerification {
    readonly source: ReferenceSource;
    /** The versioned config name, when endorsed. */
    readonly name: string;
    /** Lowercase hex SHA-256 of the config bytes. */
    readonly digest: string;
    /** The endorsement reference, when endorsed. */
    readonly reference: string;
    readonly signingKeyHint: string;
    /** Undefined when the config was not approved by a timestamped endorsement. */
    readonly approvalTime?: Date;
    /**
     * The registry ID the endorsement was accepted under: the one its
     * certificate assigns, the public registry ID for a key-signed registry
     * approval, "" when none applies.
     */
    readonly registryID: string;
    /** When a certificate-signed approval's signature was made; undefined otherwise. */
    readonly signatureTime?: Date;
}
/** A verified release artifact: the runtime or the platform endorsements. */
export interface ArtifactVerification {
    readonly source: ReferenceSource;
    readonly repo: string;
    readonly tag: string;
    readonly digest: string;
    readonly name: string;
    readonly commit: string;
    /** Undefined when no freshness approval was consulted. */
    readonly approvalTime?: Date;
}
/**
 * How a verification was performed. The verifier and the client that called
 * it fill it in from their own state; none of it is attested by or checked
 * against the document.
 */
export interface VerificationMetadata {
    /** The name and version of the SDK that verified the document. */
    readonly verifier: {
        readonly name: string;
        readonly version: string;
    };
    /** The instant that the document was appraised at. It is not a freshness guarantee. */
    readonly verifiedAt: Date;
    /**
     * The host, with an optional port, that the client contacted for the
     * document: for an enclave client its enclave, even through an EHBP proxy,
     * for a router client the router that it chose, and for a gateway client
     * the replica. It is what the client connected to, not an attested fact,
     * so it proves nothing about the enclave. The verifier doesn't know the
     * host and leaves it undefined; a client sets it on every report that it
     * hands out, and a caller that runs the verifier itself can set it with
     * {@link VerificationReport.withHost}.
     */
    readonly host?: string;
}
/**
 * A measurement in the report's JSON form: the platform, and each register
 * that it holds as lowercase hex. A code measurement leaves out the
 * registers that the release leaves to the platform.
 */
export type MeasurementJSON = {
    readonly platform: "sev-snp";
    readonly launch?: string;
} | {
    readonly platform: "tdx";
    readonly mrtd?: string;
    readonly rtmr0?: string;
    readonly rtmr1?: string;
    readonly rtmr2?: string;
    readonly rtmr3?: string;
};
/**
 * A {@link ConfigVerification} in the report's JSON form, with times as RFC
 * 3339 strings in UTC. A member that the config doesn't have, such as the
 * reference of a config that no endorsement supplied, is left out.
 */
export interface ConfigVerificationJSON {
    readonly source: ReferenceSource;
    readonly name?: string;
    readonly digest: string;
    readonly reference?: string;
    readonly signing_key_hint?: string;
    readonly approval_time?: string;
    readonly registry_id?: string;
    readonly signature_time?: string;
}
/**
 * An {@link ArtifactVerification} in the report's JSON form, with its time
 * as an RFC 3339 string in UTC. A member that the artifact doesn't have,
 * such as the name of an embedded artifact, is left out.
 */
export interface ArtifactVerificationJSON {
    readonly source: ReferenceSource;
    readonly repo?: string;
    readonly tag?: string;
    readonly digest: string;
    readonly name?: string;
    readonly commit?: string;
    readonly approval_time?: string;
}
/**
 * The `verified_facts` object of the report's JSON form, as
 * {@link VerifiedFacts.toJSON} returns it. The channel keys appear only in
 * `crypto_material`.
 */
export interface VerifiedFactsJSON {
    readonly config_repo: string;
    readonly code_digest: string;
    readonly code_tag?: string;
    /** Left out when the release fixes no register on the enclave's platform. */
    readonly code_measurement?: MeasurementJSON;
    readonly enclave_measurement: MeasurementJSON;
    readonly config?: ConfigVerificationJSON;
    readonly runtime?: ArtifactVerificationJSON;
    readonly platform?: ArtifactVerificationJSON;
    readonly crypto_material: readonly CryptoMaterialItem[];
    readonly freshness_expires_at?: string;
}
/** The `metadata` object of the report's JSON form. */
export interface VerificationMetadataJSON {
    /** The appraisal instant, as an RFC 3339 string in UTC. */
    readonly verified_at: string;
    /** The name and version of the SDK that verified the document. */
    readonly verifier?: {
        readonly name: string;
        readonly version: string;
    };
    /** The host that the client contacted for the document, present only in a report that a client produced. Not attested. */
    readonly host?: string;
}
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
export declare class VerifiedFacts {
    /** Digest of the verified code or runtime artifact. */
    readonly codeDigest: string;
    /** Release tag of the verified code or runtime artifact. */
    readonly codeTag: string;
    /** The selected code or runtime repository, without version pins. */
    readonly configRepo: string;
    /** Registers the release fixes on the enclave's platform; unset registers are left to the platform. */
    readonly codeMeasurement: Expected;
    /** The quote's authenticated registers. */
    readonly enclaveMeasurement: Measurement;
    /** Every crypto-material item the quote endorsed, as sent. */
    readonly cryptoMaterial: readonly CryptoMaterialItem[];
    /** The verified config, for a config-based document. */
    readonly config?: ConfigVerification;
    /** The verified runtime release, for a config-based document. */
    readonly runtime?: ArtifactVerification;
    /** The verified platform endorsements, for a config-based document. */
    readonly platform?: ArtifactVerification;
    /** Earliest approval/freshness timestamp plus the maximum age, capped by CPU collateral validity. */
    readonly freshnessExpiresAt?: Date;
    private constructor();
    /** The data of the endorsed item with the given id and format, or undefined. */
    cryptoMaterialData(id: string, format: string): string | undefined;
    /** The endorsed TLS SPKI fingerprint, or undefined if the document endorses none in that format. */
    get tlsPublicKeyFP(): string | undefined;
    /**
     * The endorsed HPKE public key in lowercase hex, or undefined if the
     * document endorses none in a known HPKE key format. The key is in the
     * format that {@link hpkePublicKeyFormat} names: a 32-byte X25519 key, or
     * a 1216-byte MLKEM768-X25519 key.
     */
    get hpkePublicKey(): string | undefined;
    /**
     * The format of {@link hpkePublicKey}, which names the KEM that bodies are
     * sealed with: {@link KEY_X25519_HPKE_V1_FORMAT} or
     * {@link KEY_MLKEM768_X25519_HPKE_V1_FORMAT}. Undefined when
     * {@link hpkePublicKey} is.
     */
    get hpkePublicKeyFormat(): string | undefined;
    /**
     * The endorsed `hpke-pq` key in lowercase hex: a 1216-byte
     * MLKEM768-X25519 key, which a client that implements MLKEM768-X25519
     * prefers to {@link hpkePublicKey}. Undefined if the document endorses
     * none in the {@link KEY_MLKEM768_X25519_HPKE_V1_FORMAT} format.
     */
    get hpkePQPublicKey(): string | undefined;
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
    toJSON(): VerifiedFactsJSON;
}
/** The data of the first item with the given id and format, or undefined. */
export declare function cryptoMaterialData(items: readonly CryptoMaterialItem[], id: string, format: string): string | undefined;
