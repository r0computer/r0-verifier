// Modified by r0, 2026
import { decodeLowerHex } from "../../internal/canonical.js";
import { raw, str } from "../../internal/json/decode.js";
import { unmarshalData } from "./collateral.js";
import { requireBundle } from "./sigstore.js";
/** Carries the build attestation of one container image {digest, sigstore_bundle}. */
export const CONTAINER_PROVENANCE_V1_FORMAT = "https://tinfoil.sh/collateral/container-provenance/v1";
const SHA256_SIZE = 32;
export function decodeContainerProvenance(entry) {
    const data = unmarshalData(entry, entry.format, ["digest", "sigstore_bundle"], (o) => ({
        digest: str(o, "digest"),
        bundle: raw(o, "sigstore_bundle"),
    }));
    decodeLowerHex("container digest", data.digest, SHA256_SIZE);
    return { digest: data.digest, bundle: requireBundle(entry, data.bundle) };
}
