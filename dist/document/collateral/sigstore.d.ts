// Modified by r0, 2026
import type { JsonValue } from "../../internal/json/index.js";
import { type Entry } from "./collateral.js";
/** A Sigstore reference-values entry. Repo and tag are hints; the bundle authenticates. */
export interface SigstoreRef {
    readonly repo: string;
    readonly tag: string;
    readonly digest: string;
    readonly bundle: JsonValue;
}
/** A freshness witness or approval bundle. */
export interface Freshness {
    readonly format: string;
    readonly bundle: JsonValue;
}
/** Requires a non-empty digest and a bundle. */
export declare function decodeSigstoreRef(entry: Entry): SigstoreRef;
/** Requires a bundle; records the entry's format. */
export declare function decodeFreshness(entry: Entry): Freshness;
/** Rejects a missing or null sigstore_bundle. Whether it verifies is for provenance to judge. */
export declare function requireBundle(entry: Entry, bundle: JsonValue | undefined): JsonValue;
