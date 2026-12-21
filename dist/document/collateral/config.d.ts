// Modified by r0, 2026
import { type Entry } from "./collateral.js";
/**
 * Decoded, unauthenticated config material. Plain config/v1 collateral has no
 * reference or bundle and requires caller authorization; a signed reference
 * must match the independently verified endorsement. Only v2 endorsement
 * collateral may carry a registry issuer certificate or omit the config
 * bytes (a digest-only deployment).
 */
export interface ConfigEndorsement {
    /** "sha256:<hex>" endorsement reference; "" for plain config/v1. */
    readonly reference: string;
    /** The exact config bytes; absent for a digest-only v2 endorsement. */
    readonly config?: Uint8Array;
    /**
     * The sigstore_bundle member's JSON text as sent, byte for byte as it
     * appears in the document; undefined when absent. `JSON.parse` turns it
     * into a plain object.
     */
    readonly bundle?: string;
    /** The DER certificate of the registry issuer that certified the signing certificate, when present. */
    readonly issuer?: Uint8Array;
}
export declare function decodeConfigEndorsement(entry: Entry): ConfigEndorsement;
