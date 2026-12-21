// Modified by r0, 2026
import { type Layer } from "./errors.js";
import { type Expected, type Measurement } from "./measurement.js";
import { type ArtifactVerification, type ArtifactVerificationJSON, type ConfigVerification, type ConfigVerificationJSON, type MeasurementJSON, type VerificationMetadata, type VerificationMetadataJSON, type VerifiedFacts, type VerifiedFactsJSON } from "./verification.js";
/**
 * The outcome of a {@link Step}: `passed` when every check of its layer ran
 * and passed, `failed` when its layer rejected the document, `skipped` when
 * the layer had nothing to check, as for provenance when the verifier
 * embeds every reference value, and `not_run` when the step did not run in
 * full because another layer rejected the document first.
 */
export type StepStatus = "passed" | "failed" | "skipped" | "not_run";
/** The outcome of one verification layer. */
export interface Step {
    readonly layer: Layer;
    readonly status: StepStatus;
    /**
     * For a failed step, the message of the check that failed: the
     * {@link VerificationError}'s message without its `verification error:
     * <layer>: ` prefix, since the step already names its layer. For a skipped
     * step, the reason that it was skipped, and "" otherwise. It is
     * diagnostic: callers must not parse it.
     */
    readonly message: string;
}
/** What the CPU's authenticated quote proves. */
export interface CPUEvidence {
    /** Every register that the hardware measured, in its platform's native layout. */
    readonly measurement: Measurement;
}
/**
 * What the document and its hardware evidence claim. The policy step is the
 * only one that binds the channel keys to the enclave, so in a rejected
 * report the key fingerprints are always unverified: they are only what the
 * document claims, and must be shown as such.
 */
export interface MeasuredFacts {
    /** Set only once the quote step passed, so that what it holds came from the hardware. */
    readonly cpu?: CPUEvidence;
    /** The SHA-256 fingerprint of the TLS key's SPKI, lowercase hex, that the document endorses, if any. */
    readonly tlsPublicKeyFP?: string;
    /** The lowercase-hex SHA-256 of the HPKE public key's bytes that the document endorses, in either HPKE key format, if any; never the key itself. */
    readonly hpkePublicKeyFP?: string;
    /** The lowercase-hex SHA-256 of the MLKEM768-X25519 key's bytes that the document's `hpke-pq` item endorses, if any; never the key itself. */
    readonly hpkePQPublicKeyFP?: string;
}
/** The reference values that the provenance step accepted: what the enclave should be running. */
export interface ExpectedFacts {
    /** The selected code or runtime repository, without version pins. */
    readonly configRepo: string;
    /** The code release, or the runtime for a config-based verification. */
    readonly artifact: ArtifactVerification;
    /** The config that a config-based verification accepted; undefined for a code release. */
    readonly config?: ConfigVerification;
    /** The platform endorsements that a config-based verification accepted; undefined for a code release. */
    readonly platform?: ArtifactVerification;
    /**
     * The registers that the release fixes, in the layout of the platform that
     * the document's CPU evidence names; a register that the release leaves to
     * the platform is unset. Undefined if the release fixes nothing usable on
     * that platform. The values are authenticated; the platform that selects
     * their layout is authenticated only once the quote step passed.
     */
    readonly codeMeasurement?: Expected;
    /**
     * Every register that the quote must attest: the code measurement, the
     * verifier's pinned registers and the platform registers that the
     * endorsed platform supplies, such as TDX MRTD and RTMR0. Set once the
     * policy step resolved them, even if a later check of that step failed,
     * and undefined otherwise.
     */
    readonly measurement?: Measurement;
}
/**
 * What a rejected verification established before the step that failed.
 * Every value in them is authenticated, except the key fingerprints, which
 * {@link MeasuredFacts} describes, and the platform that selects the layout
 * of the code measurement before the quote step passed, which
 * {@link ExpectedFacts} describes.
 */
export interface PartialFacts {
    /** Undefined unless the provenance step passed or was skipped. */
    readonly expected?: ExpectedFacts;
    /** Undefined unless the envelope step passed. */
    readonly measured?: MeasuredFacts;
}
/**
 * The version of the report's JSON form, which {@link VerificationReportJSON}
 * carries as `schema_version`. Adding a member keeps the version; removing
 * or renaming one, or changing its type or its meaning, bumps it.
 */
export declare const REPORT_SCHEMA_VERSION = 1;
/** A {@link Step} in the report's JSON form. */
export interface StepJSON {
    readonly layer: Layer;
    readonly status: StepStatus;
    /** Present only for a failed or a skipped step. */
    readonly message?: string;
}
/** The `measured` object of the report's JSON form. */
export interface MeasuredFactsJSON {
    readonly cpu_measurement?: MeasurementJSON;
    /** Unverified: only what the document claims. */
    readonly tls_public_key_fp?: string;
    /** Unverified: only what the document claims. */
    readonly hpke_public_key_fp?: string;
    /** Unverified: only what the document claims. */
    readonly hpke_pq_public_key_fp?: string;
}
/** The `expected` object of the report's JSON form. */
export interface ExpectedFactsJSON {
    readonly config_repo: string;
    readonly artifact: ArtifactVerificationJSON;
    readonly config?: ConfigVerificationJSON;
    readonly platform?: ArtifactVerificationJSON;
    /** Left out when the release fixes no register on the platform that the document's CPU evidence names. */
    readonly code_measurement?: MeasurementJSON;
    readonly measurement?: MeasurementJSON;
}
/** The `partial_facts` object of the report's JSON form. */
export interface PartialFactsJSON {
    readonly expected?: ExpectedFactsJSON;
    readonly measured?: MeasuredFactsJSON;
}
/**
 * A {@link VerificationReport} in the JSON form that every Tinfoil SDK
 * exports, as `toJSON()` returns it and `JSON.stringify` writes it:
 * snake_case members, registers, digests and key fingerprints as lowercase
 * hex, and times as RFC 3339 strings in UTC. A fact that was not
 * established is left out, and no member is `null` or `""`, but a fact that
 * was established and holds nothing stays, as in `"measured": {}`. Exactly
 * one of `verified_facts` and `partial_facts` is present.
 */
export interface VerificationReportJSON {
    readonly schema_version: typeof REPORT_SCHEMA_VERSION;
    readonly steps: readonly StepJSON[];
    readonly verified_facts?: VerifiedFactsJSON;
    readonly partial_facts?: PartialFactsJSON;
    readonly metadata: VerificationMetadataJSON;
}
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
export declare class VerificationReport {
    /**
     * One step for each layer, in layer order: today `envelope`, `provenance`,
     * `quote` and `policy`. A later version may add a layer, and with it a
     * step.
     */
    readonly steps: readonly Step[];
    /** Set if and only if no step failed. It is the only part of a report that carries the keys that a channel binds to. */
    readonly verifiedFacts?: VerifiedFacts;
    /** Set if and only if a step failed: what the steps before the failure established. */
    readonly partialFacts?: PartialFacts;
    /**
     * The verifier's name and version, the instant that the document was
     * appraised at, and, in a report that a client handed out, the host that
     * the client contacted. The document does not attest them.
     */
    readonly metadata: VerificationMetadata;
    private constructor();
    /** The step that failed, or undefined when none did. */
    failedStep(): Step | undefined;
    /** A copy of the report that shares nothing with it, register bytes and dates included. */
    clone(): VerificationReport;
    /**
     * A copy of the report, as {@link clone} makes it, whose
     * `metadata.host` is `host`, the host with an optional port that the
     * document was fetched from; "" leaves the host out. The verifier doesn't
     * know where a document came from, so its reports have no host, and the
     * clients set it on every report that they hand out. The host is not
     * attested: it proves nothing about the enclave.
     */
    withHost(host: string): VerificationReport;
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
    toJSON(): VerificationReportJSON;
}
/**
 * The fingerprint that {@link MeasuredFacts.hpkePublicKeyFP} reports for
 * `key`, an HPKE public key in lowercase hex as a document endorses it and
 * {@link VerifiedFacts.hpkePublicKey} returns it: the lowercase-hex SHA-256
 * of the key's bytes. Undefined if `key` is empty or not lowercase hex.
 */
export declare function hpkePublicKeyFP(key: string): Promise<string | undefined>;
