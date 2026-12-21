// Modified by r0, 2026
import { type JsonValue } from "../internal/json/index.js";
import { type CollateralSet, type CpuEndorsements } from "./collateral/collateral.js";
import type { ConfigEndorsement } from "./collateral/config.js";
import { type RuntimeCollateral } from "./collateral/runtime.js";
import type { Freshness, SigstoreRef } from "./collateral/sigstore.js";
export type { CpuEndorsements } from "./collateral/collateral.js";
export declare const ATTESTATION_V3_FORMAT = "https://tinfoil.sh/predicate/attestation/v3";
export declare const REPORT_DATA_V1_ALGORITHM = "https://tinfoil.sh/report-data/v1";
export declare const CRYPTO_MATERIAL_V1_FORMAT = "https://tinfoil.sh/crypto-material/v1";
export declare const DEVICE_EVIDENCE_V1_FORMAT = "https://tinfoil.sh/device-evidence/v1";
export declare const SEV_SNP_REPORT_V1_FORMAT = "https://tinfoil.sh/format/sev-snp-report/v1";
export declare const TDX_QUOTE_V1_FORMAT = "https://tinfoil.sh/format/tdx-quote/v1";
export declare const NVIDIA_GPU_EVIDENCE_V1_FORMAT = "https://tinfoil.sh/format/nvidia-gpu-evidence/v1";
export declare const KEY_SPKI_FP_SHA256_V1_FORMAT = "https://tinfoil.sh/key/spki-fp-sha256/v1";
export declare const KEY_SPKI_V1_FORMAT = "https://tinfoil.sh/key/spki/v1";
export declare const KEY_X25519_HPKE_V1_FORMAT = "https://tinfoil.sh/key/x25519-hpke/v1";
/** An MLKEM768-X25519 (X-Wing) HPKE public key: the ML-KEM-768 encapsulation key followed by the X25519 key. */
export declare const KEY_MLKEM768_X25519_HPKE_V1_FORMAT = "https://tinfoil.sh/key/mlkem768-x25519-hpke/v1";
export declare const CRYPTO_MATERIAL_ID_TLS = "tls";
export declare const CRYPTO_MATERIAL_ID_HPKE = "hpke";
/** The optional item that holds a second HPKE key, in the MLKEM768-X25519 format only. */
export declare const CRYPTO_MATERIAL_ID_HPKE_PQ = "hpke-pq";
/** Required challenge nonce size in bytes. */
export declare const NONCE_SIZE = 32;
/**
 * A mistake in the caller's input to {@link parse} (a nonce of the wrong
 * length), as opposed to a document that fails to parse. Callers that
 * classify failures can treat it as a caller error rather than a rejected
 * document.
 */
export declare class InvalidInputError extends Error {
    constructor(message: string);
}
/** A document's decoded hardware evidence. */
export interface CpuEvidence {
    /** Selects the platform, e.g. SEV_SNP_REPORT_V1_FORMAT. */
    readonly format: string;
    /** The raw SEV-SNP report or TDX quote. */
    readonly report: Uint8Array;
}
/** One endorsed key; the format URI determines how `data` (lowercase hex) is read. */
export interface CryptoMaterialItem {
    readonly id: string;
    readonly format: string;
    readonly data: string;
}
/** One device's evidence; the format URI versions the payload. */
export interface DeviceEvidenceItem {
    readonly id: string;
    readonly kind: string;
    readonly vendor: string;
    readonly format: string;
    /** Undefined when the member is absent. */
    readonly evidence: JsonValue | undefined;
}
/** A parsed v3 attestation document. Its accessors return copies, so a caller cannot alter what it holds. */
export declare class Document {
    #private;
    /** The collateral format, selecting a verification policy; "" decodes as FORMAT_V2. */
    collateralFormat(): string;
    cpuEvidence(): CpuEvidence;
    /** Endorsement collateral the evidence format uses, for the "cpu" subject; absent collateral is undefined. */
    cpuEndorsements(): CpuEndorsements;
    cryptoMaterialItems(): CryptoMaterialItem[];
    cryptoMaterialItem(id: string): CryptoMaterialItem | undefined;
    deviceEvidenceItems(): DeviceEvidenceItem[];
    /** The code-provenance entry. Throws NotFoundError when absent. */
    sigstoreCode(): SigstoreRef;
    /** The platform-endorsements entry. Throws NotFoundError when absent. */
    sigstorePlatform(): SigstoreRef;
    /** The freshness proof with the given collateral id. Throws NotFoundError when absent. */
    freshness(id: string): Freshness;
    /** The decoded, unauthenticated config approval (v3 collateral). Throws NotFoundError when absent. */
    configEndorsement(): ConfigEndorsement;
    /** The decoded, unauthenticated runtime approval (v3 collateral). Throws NotFoundError when absent. */
    runtime(): RuntimeCollateral;
    /** The unambiguous platform reference of a config-based document (v3 collateral). */
    configPlatform(): SigstoreRef;
    /**
     * The unauthenticated build attestation, a Sigstore bundle, of the
     * container image with the given lowercase hex SHA-256 digest. Throws
     * NotFoundError when absent.
     */
    containerProvenance(digest: string): JsonValue;
    /**
     * The REPORT_DATA the CPU quote must bind, recomputed by {@link parse}.
     * Undefined for a document that wasn't bound to a nonce, whose zero
     * REPORT_DATA must never be compared against a quote.
     */
    expectedReportData(): Uint8Array | undefined;
}
/**
 * Strictly parses a v3 document and checks its challenge bindings against
 * `expectedNonce`: nonce equality, endorsed-section hash recomputation, and
 * REPORT_DATA recomputation. A nonce of the wrong length throws
 * InvalidInputError; any other failure throws a plain Error.
 *
 * Strict means: unknown members reject (case-sensitively), duplicate member
 * names reject everywhere, hex must be lowercase, base64 canonical, and item
 * ids unique.
 */
export declare function parse(docBytes: Uint8Array, expectedNonce: Uint8Array): Promise<Document>;
/**
 * Derives REPORT_DATA (https://tinfoil.sh/report-data/v1): SHA-256 over the
 * algorithm URI then the three 32-byte inputs, in bytes [0:32]; [32:64] zero.
 */
export declare function computeReportData(nonce: Uint8Array, cryptoMaterialHash: Uint8Array, deviceEvidenceHash: Uint8Array): Promise<Uint8Array>;
/** A cryptographically random NONCE_SIZE-byte challenge. */
export declare function randomNonce(): Uint8Array;
/** Canonical base64 → strict JSON → crypto-material/v1 rules. Returns items and the raw bytes. */
export declare function parseCryptoMaterial(encoded: string): {
    items: CryptoMaterialItem[];
    raw: Uint8Array;
};
/** Canonical base64 → strict JSON → device-evidence/v1 rules. Returns items and the raw bytes. */
export declare function parseDeviceEvidence(encoded: string): {
    items: DeviceEvidenceItem[];
    raw: Uint8Array;
};
/** Collateral-format rules over raw entries (wire array). */
export declare function decodeCollateral(format: string, entries: JsonValue): CollateralSet;
