// Modified by r0, 2026
import { type JsonObject, type JsonValue } from "../../internal/json/index.js";
import { type ConfigEndorsement } from "./config.js";
import { type RuntimeCollateral } from "./runtime.js";
import { type AmdCrl, type AmdVcek } from "./sev.js";
import { type Freshness, type SigstoreRef } from "./sigstore.js";
import { type IntelPcs } from "./tdx.js";
export declare const FORMAT_V2 = "https://tinfoil.sh/predicate/attestation-collaterals/v2";
export declare const FORMAT_V3 = "https://tinfoil.sh/predicate/attestation-collaterals/v3";
export declare const AMD_VCEK_V1_FORMAT = "https://tinfoil.sh/collateral/amd-vcek/v1";
export declare const AMD_CRL_V1_FORMAT = "https://tinfoil.sh/collateral/amd-crl/v1";
export declare const INTEL_PCS_V1_FORMAT = "https://tinfoil.sh/collateral/intel-pcs/v1";
export declare const NVIDIA_GPU_V1_FORMAT = "https://tinfoil.sh/collateral/nvidia-gpu/v1";
export declare const SIGSTORE_CODE_V1_FORMAT = "https://tinfoil.sh/collateral/sigstore-code/v1";
export declare const SIGSTORE_PLATFORM_V1_FORMAT = "https://tinfoil.sh/collateral/sigstore-platform/v1";
export declare const SIGSTORE_FRESHNESS_V1_FORMAT = "https://tinfoil.sh/collateral/sigstore-freshness/v1";
export declare const ARTIFACT_FRESHNESS_V1_FORMAT = "https://tinfoil.sh/collateral/artifact-freshness/v1";
export declare const CONFIG_ENDORSEMENT_V1_FORMAT = "https://tinfoil.sh/collateral/config-endorsement/v1";
/** A config endorsement that may carry a registry issuer certificate and omit the config bytes. */
export declare const CONFIG_ENDORSEMENT_V2_FORMAT = "https://tinfoil.sh/collateral/config-endorsement/v2";
export declare const CONFIG_V1_FORMAT = "https://tinfoil.sh/collateral/config/v1";
export declare const ROLE_ENDORSEMENT = "endorsement";
export declare const ROLE_REFERENCE_VALUES = "reference-values";
export declare const SUBJECT_CPU = "cpu";
export declare const FRESHNESS_ID_CODE = "code-freshness";
export declare const FRESHNESS_ID_PLATFORM = "platform-freshness";
export declare const FRESHNESS_ID_RUNTIME = "runtime-freshness";
export declare const CONFIG_ID = "tinfoil-config";
/** One wire collateral record. `data` stays undecoded until its format is known; undefined when absent. */
export interface Entry {
    readonly id: string;
    readonly role: string;
    readonly format: string;
    readonly subjects?: readonly string[];
    readonly data: JsonValue | undefined;
}
/** Thrown (or wrapped) when a required collateral entry is absent. */
export declare class NotFoundError extends Error {
    constructor(what: string);
}
/** Vendor collateral for the reserved "cpu" subject. */
export interface CpuEndorsements {
    readonly amdVcek?: AmdVcek;
    readonly amdCrl?: AmdCrl;
    readonly intelPcs?: IntelPcs;
}
/** Decoded collateral: the first entry per purpose, freshness by id. */
export interface CollateralSet {
    readonly cpu: CpuEndorsements;
    readonly sigstoreCode?: SigstoreRef;
    readonly sigstorePlatform?: SigstoreRef;
    readonly config?: ConfigEndorsement;
    readonly runtime?: RuntimeCollateral;
    readonly freshness: ReadonlyMap<string, Freshness>;
    /** The container build attestations, as Sigstore bundles, by image digest. */
    readonly containers: ReadonlyMap<string, JsonValue>;
    readonly configPlatform?: SigstoreRef;
}
/**
 * Decodes the wire array into entries; an entry with a member outside the
 * known set rejects. null decodes as no entries.
 */
export declare function decodeEntries(v: JsonValue | undefined): Entry[];
/**
 * Validates every entry's shape, decodes known role+format pairs, and
 * enforces reserved ids. An entry with no decoder for its role and format is
 * shape-checked and dropped. An endorsement entry serves the CPU only when its
 * subjects include "cpu".
 */
export declare function decode(entries: readonly Entry[]): CollateralSet;
/**
 * Strictly decodes an entry's data object with the given member set (any
 * other member rejects) and reads its fields with `read`. Any shape or type
 * error from either step carries the entry's context.
 */
export declare function unmarshalData<T>(entry: Entry, label: string, known: readonly string[], read: (data: JsonObject) => T): T;
/** The single config-platform reference (id "platform"). */
export declare function configPlatform(set: CollateralSet): SigstoreRef;
