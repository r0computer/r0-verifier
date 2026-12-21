// Modified by r0, 2026
import type { ConfigEndorsement } from "./document/collateral/config.js";
import { type RuntimeReference } from "./document/collateral/runtime.js";
import { type Expected } from "./measurement.js";
import { type VerificationReport } from "./report.js";
/**
 * Who vouches for the config that an enclave runs: one of {@link Registries},
 * {@link ConfigSigningKeys}, {@link ConfigAuthorizer}, {@link EmbeddedConfig}
 * or {@link EmbeddedConfigReference}, told apart by `kind`. Undefined selects
 * Tinfoil's public registry. Every choice other than undefined requires
 * attestation-collaterals/v3.
 */
export type ConfigTrust = Registries | ConfigSigningKeys | ConfigAuthorizer | EmbeddedConfig | EmbeddedConfigReference;
/**
 * Trusts configs that exactly these registries endorse, under Tinfoil's
 * registry root, in place of the public registry alone. To keep the public
 * registry, list {@link PUBLIC_REGISTRY_ID}: `[PUBLIC_REGISTRY_ID, ...mine]`.
 * `ids` must be non-empty, canonical and without repeats.
 */
export interface Registries {
    readonly kind: "registries";
    readonly ids: readonly string[];
}
/**
 * Trusts configs whose endorsements these PEM-encoded P-256 public keys
 * sign, in place of Tinfoil's registry root. This trust path uses no
 * registry IDs and doesn't authorize artifact freshness. `keys` must not be
 * empty.
 */
export interface ConfigSigningKeys {
    readonly kind: "configSigningKeys";
    readonly keys: readonly string[];
}
/**
 * Replaces config endorsement verification with the caller's policy.
 * `authorize` receives detached, untrusted material and must throw for
 * config bytes that it doesn't authorize; a throw rejects the document at
 * the provenance layer. It may run concurrently. Runtime, platform and
 * hardware checks still apply. Approval authenticates no registry name or
 * timestamp, so a `project` pin is a {@link UsageError}.
 */
export interface ConfigAuthorizer {
    readonly kind: "configAuthorizer";
    readonly authorize: (endorsement: ConfigEndorsement) => void | Promise<void>;
}
/**
 * Trusts the exact config bytes that the caller supplies, in place of a
 * registry endorsement; the digest and the runtime that the config pins are
 * taken from the bytes. `name`, an /org/project/revision identity, optionally
 * names them, and a `project` pin must then match it. The bytes must come
 * from trusted client configuration and be a JSON config. The document must
 * still prove every container build that the config requires.
 */
export interface EmbeddedConfig {
    readonly kind: "embeddedConfig";
    /** The /org/project/revision name; absent or "" leaves the name unpinned. */
    readonly name?: string;
    readonly bytes: Uint8Array;
}
/**
 * Trusts an exact config that the caller identifies without disclosing its
 * bytes: the hex SHA-256 `digest` of its bytes and the `runtime` release that
 * it pins. The quote must still bind the digest. Otherwise it is
 * {@link EmbeddedConfig}, except that the container builds that the config
 * requires are checked only when the document carries the config bytes.
 */
export interface EmbeddedConfigReference {
    readonly kind: "embeddedConfigReference";
    /** The /org/project/revision name; absent or "" leaves the name unpinned. */
    readonly name?: string;
    /** Lowercase hex SHA-256 of the config bytes. */
    readonly digest: string;
    /** The runtime release that the config pins (its `cvm-version`). */
    readonly runtime: RuntimeReference;
}
/**
 * How the runtime and platform artifacts are trusted: {@link EndorsedArtifacts}
 * or {@link EmbeddedArtifacts}, told apart by `kind`. Undefined selects
 * `{ kind: "endorsedArtifacts" }`.
 */
export type ArtifactTrust = EndorsedArtifacts | EmbeddedArtifacts;
/**
 * Trusts runtime and platform artifacts that the document's endorsements
 * authenticate and whose freshness approvals `freshnessKeys` sign:
 * PEM-encoded P-256 public keys. Undefined `freshnessKeys` selects Tinfoil's
 * public keys, which approve artifacts only and authorize no config. An
 * explicit key set requires attestation-collaterals/v3, and an empty one is
 * a {@link UsageError}.
 */
export interface EndorsedArtifacts {
    readonly kind: "endorsedArtifacts";
    readonly freshnessKeys?: readonly string[];
}
/**
 * Trusts caller-supplied runtime and platform artifacts in place of their
 * endorsements, and requires attestation-collaterals/v3. `runtime` is the
 * exact runtime manifest that the config pins, and `platform` is a
 * platform-endorsements/v2 policy artifact. No endorsement is consulted for
 * a supplied artifact, even if the document carries one. An artifact that
 * is left out is still endorsed, with its freshness approval signed by
 * `freshnessKeys`, as {@link EndorsedArtifacts} describes. At least one
 * artifact must be supplied, and `freshnessKeys` must be left out when both
 * are, since nothing is left for them to verify. Hardware authentication,
 * component bindings and pins remain mandatory. These values must come from
 * trusted client configuration.
 */
export interface EmbeddedArtifacts {
    readonly kind: "embeddedArtifacts";
    readonly runtime?: Uint8Array;
    readonly platform?: Uint8Array;
    readonly freshnessKeys?: readonly string[];
}
/**
 * The checks that a verifier applies on top of its config trust, as plain
 * data. Every field is optional, and the empty policy keeps every default:
 * no register pins, the seven-day freshness bound, and runtime and platform
 * artifacts that Tinfoil's public keys endorse.
 */
export interface Policy {
    /**
     * Registers that the enclave must match in addition to the release's: each
     * set register fills one that the release leaves open, and must equal one
     * that the release fixes. Pins for one platform reject every enclave on the
     * other. It is copied, so later changes by the caller have no effect.
     */
    readonly pinnedRegisters?: Expected;
    /** How old an authenticated witness may be; 0 or undefined selects seven days, and a negative age is a {@link UsageError}. */
    readonly freshnessMaxAgeMs?: number;
    /** How the runtime and platform artifacts are trusted; undefined selects `{ kind: "endorsedArtifacts" }`. */
    readonly artifacts?: ArtifactTrust;
}
/**
 * Names the workload a caller trusts. `repo` and `project` are separate
 * namespaces with unrelated owners, so neither is satisfied by the other's
 * collateral. Setting both accepts either; with neither, any config the
 * verifier's trust authorizes is accepted, which is a UsageError under default
 * config trust. An absent part and "" are the same.
 */
export interface Pin {
    /** A GitHub repository, `owner/name[@tag][@sha256:digest]`. */
    readonly repo?: string;
    /** A config registry project, `org/project[@revision][@sha256:digest]`. */
    readonly project?: string;
}
/**
 * Appraises v3 attestation documents against a fixed policy. Immutable once
 * built, and built only by {@link Verifier.create}: the constructor is
 * private, so type-checked code cannot call it, and a call from untyped
 * code is refused at runtime.
 */
export declare class Verifier {
    #private;
    /** The freshness window in milliseconds. */
    readonly freshnessMaxAgeMs: number;
    /**
     * The caller's pinned registers, or undefined. A frozen copy taken when the
     * verifier was built; its register bytes are shared across reads and must
     * not be mutated.
     */
    readonly pinnedRegisters: Expected | undefined;
    private constructor();
    /**
     * Builds a verifier that trusts configs as `config` selects and applies
     * `policy`. Undefined `config` selects Tinfoil's public registry, and an
     * undefined or empty `policy` keeps every default: the embedded production
     * trust roots, Tinfoil's public artifact signing keys and a seven-day
     * freshness bound. Both are copied, so later changes by the caller have no
     * effect. Throws UsageError for an invalid field, an unknown `kind` among
     * them.
     */
    static create(config?: ConfigTrust, policy?: Policy): Promise<Verifier>;
    /**
     * Throws UsageError, without a document or network I/O, for a pin that
     * verification rejects whatever the document: one that names nothing under
     * default config trust, a malformed reference, a
     * `repo` set alone when the verifier verifies registry collateral only, or
     * a `project` that its config authorizer or embedded config cannot match.
     */
    checkPinVerifiability(pin: Pin): void;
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
    verifyV3(docBytes: Uint8Array, nonce: Uint8Array, pin: Pin): Promise<VerificationReport>;
    /**
     * Like {@link verifyV3}, but `verificationTime` replaces the clock in every
     * time-bound check (freshness, vendor certificate and CRL validity), and
     * the report's `metadata.verifiedAt` reports it.
     */
    verifyV3At(docBytes: Uint8Array, nonce: Uint8Array, pin: Pin, verificationTime: Date): Promise<VerificationReport>;
}
