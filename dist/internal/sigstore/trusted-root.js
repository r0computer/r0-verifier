// Modified by r0, 2026
/**
 * The Sigstore trusted root: certificate authorities, transparency logs,
 * certificate-transparency logs and timestamp authorities, each with a
 * validity window.
 */
import { SIGSTORE_TRUSTED_ROOT_JSON } from "../../trust/sigstore-trusted-root.js";
import { toHex, utf8 } from "../bytes.js";
import { decodeBase64 } from "../canonical.js";
import { arr, object, optStruct, str, struct } from "../json/decode.js";
import { strictParse } from "../json/index.js";
import { parseRfc3339 } from "../rfc3339.js";
export const TRUSTED_ROOT_MEDIA_TYPE = "application/vnd.dev.sigstore.trustedroot+json;version=0.1";
// Member sets of the trusted-root records; a member outside them rejects.
const ROOT_MEMBERS = ["mediaType", "tlogs", "certificateAuthorities", "ctlogs", "timestampAuthorities"];
const LOG_MEMBERS = ["baseUrl", "hashAlgorithm", "publicKey", "logId", "checkpointKeyId", "operator"];
const PUBLIC_KEY_MEMBERS = ["rawBytes", "keyDetails", "validFor"];
const AUTHORITY_MEMBERS = ["subject", "uri", "certChain", "validFor", "operator"];
const CHAIN_MEMBERS = ["certificates"];
const CERTIFICATE_MEMBERS = ["rawBytes"];
const VALIDITY_MEMBERS = ["start", "end"];
const LOG_ID_MEMBERS = ["keyId"];
/** The WebCrypto import parameters for each key type a log may declare. */
const KEY_ALGORITHMS = {
    PKIX_ECDSA_P256_SHA_256: { name: "ECDSA", namedCurve: "P-256" },
    PKIX_ECDSA_P384_SHA_384: { name: "ECDSA", namedCurve: "P-384" },
    PKIX_ECDSA_P521_SHA_512: { name: "ECDSA", namedCurve: "P-521" },
    PKIX_ED25519: { name: "Ed25519" },
};
/** Parses trusted-root JSON (media type trustedroot+json version 0.1). */
export async function parseTrustedRoot(json) {
    let value;
    try {
        value = strictParse(json);
    }
    catch (err) {
        throw new Error(`parsing trusted root: ${err.message}`);
    }
    if (value === null)
        throw new Error("parsing trusted root: document is null");
    const root = object(value, "trusted root", ROOT_MEMBERS);
    const mediaType = str(root, "mediaType");
    if (mediaType !== TRUSTED_ROOT_MEDIA_TYPE) {
        throw new Error(`unsupported trusted root media type ${JSON.stringify(mediaType)}`);
    }
    return {
        json: value,
        certificateAuthorities: list(root, "certificateAuthorities", AUTHORITY_MEMBERS).map(authority),
        transparencyLogs: await Promise.all(list(root, "tlogs", LOG_MEMBERS).map(keyedAuthority)),
        ctLogs: await Promise.all(list(root, "ctlogs", LOG_MEMBERS).map(keyedAuthority)),
        timestampAuthorities: list(root, "timestampAuthorities", AUTHORITY_MEMBERS).map(authority),
    };
}
let embedded;
/** The embedded production trusted root. Parsed once; the result is shared. */
export function embeddedTrustedRoot() {
    if (embedded === undefined) {
        embedded = parseTrustedRoot(utf8(SIGSTORE_TRUSTED_ROOT_JSON)).catch((err) => {
            embedded = undefined;
            throw err;
        });
    }
    return embedded;
}
/** An array member of records with exactly `members`; absent is empty. A null element rejects. */
function list(o, key, members) {
    const items = arr(o, key) ?? [];
    return items.map((item, i) => {
        if (item === null)
            throw new Error(`trusted root ${key}[${i}] is null`);
        return object(item, `${key}[${i}]`, members);
    });
}
/** A certificate authority: its chain, reordered root first, and its validity window. */
function authority(o) {
    const chain = struct(o, "certChain", CHAIN_MEMBERS);
    const certificates = arr(chain, "certificates") ?? [];
    if (certificates.length === 0)
        throw new Error("trusted root certificate authority has an empty certificate chain");
    // The wire order is leaf (issuing certificate) first, root last.
    const chainDer = certificates
        .map((c, i) => {
        if (c === null)
            throw new Error(`trusted root certificate chain entry ${i} is null`);
        const der = decodeBase64("certificate rawBytes", str(object(c, "certificate", CERTIFICATE_MEMBERS), "rawBytes"));
        if (der.length === 0)
            throw new Error("trusted root certificate rawBytes is empty");
        return der;
    })
        .reverse();
    return { chainDer, ...validity(o) };
}
/** A log: its key imported for verification, the id entries name it by, and its validity window. */
async function keyedAuthority(o) {
    const hashAlgorithm = str(o, "hashAlgorithm");
    if (hashAlgorithm !== "SHA2_256") {
        throw new Error(`unsupported transparency log hash algorithm ${JSON.stringify(hashAlgorithm)}`);
    }
    const key = struct(o, "publicKey", PUBLIC_KEY_MEMBERS);
    const spki = decodeBase64("publicKey rawBytes", str(key, "rawBytes"));
    if (spki.length === 0)
        throw new Error("transparency log public key is empty");
    const keyDetails = str(key, "keyDetails");
    const algorithm = KEY_ALGORITHMS[keyDetails];
    if (algorithm === undefined)
        throw new Error(`unsupported transparency log key type ${JSON.stringify(keyDetails)}`);
    let publicKey;
    try {
        publicKey = await crypto.subtle.importKey("spki", spki, algorithm, true, ["verify"]);
    }
    catch (err) {
        throw new Error(`importing transparency log key: ${err.message}`);
    }
    // A log is named by the id it states, since that is what its entries
    // carry; logs derive it differently (SHA-256 of the key for most, another
    // form for some newer ones), so a root that states none is rejected
    // rather than guessed at.
    const stated = optStruct(o, "logId", LOG_ID_MEMBERS);
    const keyId = stated === undefined ? "" : str(stated, "keyId");
    if (keyId === "")
        throw new Error("transparency log states no log id");
    const logId = toHex(decodeBase64("logId keyId", keyId));
    if (logId.length !== 64)
        throw new Error("transparency log id is not 32 bytes");
    return { logId, publicKey, ...validity(key) };
}
/** The `validFor` window: `start` is required, `end` optional, both RFC 3339. */
function validity(o) {
    const window = struct(o, "validFor", VALIDITY_MEMBERS);
    const start = str(window, "start");
    if (start === "")
        throw new Error("trusted root validity window has no start");
    const validFrom = timestamp(start);
    const end = str(window, "end");
    if (end === "")
        return { validFrom };
    const validTo = timestamp(end);
    if (validTo.getTime() < validFrom.getTime())
        throw new Error("trusted root validity window ends before it starts");
    return { validFrom, validTo };
}
function timestamp(s) {
    return parseRfc3339(s, "trusted root time");
}
