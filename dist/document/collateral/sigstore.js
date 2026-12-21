// Modified by r0, 2026
import { raw, str } from "../../internal/json/decode.js";
import { unmarshalData } from "./collateral.js";
/** Requires a non-empty digest and a bundle. */
export function decodeSigstoreRef(entry) {
    const data = unmarshalData(entry, entry.format, ["repo", "tag", "digest", "sigstore_bundle"], (o) => ({
        repo: str(o, "repo"),
        tag: str(o, "tag"),
        digest: str(o, "digest"),
        bundle: raw(o, "sigstore_bundle"),
    }));
    const digest = data.digest;
    // Tag is an optional hint and repo is checked by provenance where it
    // matters; the digest and bundle are what verification needs.
    if (digest === "")
        throw new Error(`${entry.format} collateral entry "${entry.id}" is missing digest`);
    const bundle = requireBundle(entry, data.bundle);
    return { repo: data.repo, tag: data.tag, digest, bundle };
}
/** Requires a bundle; records the entry's format. */
export function decodeFreshness(entry) {
    const bundle = unmarshalData(entry, entry.format, ["sigstore_bundle"], (o) => raw(o, "sigstore_bundle"));
    return { format: entry.format, bundle: requireBundle(entry, bundle) };
}
/** Rejects a missing or null sigstore_bundle. Whether it verifies is for provenance to judge. */
export function requireBundle(entry, bundle) {
    if (bundle === undefined || bundle === null) {
        throw new Error(`${entry.format} collateral entry "${entry.id}" is missing sigstore_bundle`);
    }
    return bundle;
}
