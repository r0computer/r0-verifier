// Modified by r0, 2026
/** Reads the container builds that a Tinfoil config requires. */
import { isLowerHex } from "../canonical.js";
import { object, raw, str } from "../json/decode.js";
import { strictParse } from "../json/index.js";
/** Precedes the hex SHA-256 digest that ends a pinned image reference. */
const IMAGE_DIGEST_PREFIX = "@sha256:";
const SHA256_HEX_LENGTH = 64;
const GITHUB_MEMBER = "github";
const GITHUB_MEMBERS = ["repository", "repository_id", "workflow", "ref", "commit"];
/**
 * Returns the builds that a config requires, in container order. A
 * requirement of any shape but the one it reads is an error, so that an
 * unknown kind of requirement is never treated as met. The publisher and
 * guest own validation of the values.
 */
export function configContainerProvenance(config) {
    let containers;
    try {
        containers = raw(object(strictParse(config), "config"), "containers");
    }
    catch (err) {
        throw new Error(`parsing config containers: ${err.message}`);
    }
    if (containers === undefined)
        return [];
    if (!Array.isArray(containers) || !containers.every((container) => container instanceof Map)) {
        throw new Error("config containers must be an array of objects");
    }
    const required = [];
    for (const [index, container] of containers.entries()) {
        const provenance = raw(container, "provenance");
        if (provenance === undefined)
            continue;
        const github = exactly(exactly(provenance, [GITHUB_MEMBER])?.get(GITHUB_MEMBER), GITHUB_MEMBERS);
        const [repository, repositoryID, workflow, ref, commit] = GITHUB_MEMBERS.map((name) => github?.get(name));
        if (typeof repository !== "string" || typeof repositoryID !== "string" || typeof workflow !== "string" || typeof ref !== "string" || typeof commit !== "string") {
            throw new Error(`containers[${index}].provenance must hold only github, with only the strings repository, repository_id, workflow, ref and commit`);
        }
        const image = str(container, "image");
        const split = image.length - SHA256_HEX_LENGTH;
        if (split < 0 || !image.slice(0, split).endsWith(IMAGE_DIGEST_PREFIX) || !isLowerHex(image.slice(split))) {
            throw new Error(`containers[${index}].image must end with ${IMAGE_DIGEST_PREFIX} and a lowercase hex digest`);
        }
        required.push({ digest: image.slice(split), repository, repositoryID, workflow, ref, commit });
    }
    return required;
}
/** Returns `value` when it is an object with exactly the members `names`. */
function exactly(value, names) {
    return value instanceof Map && value.size === names.length && names.every((name) => value.has(name)) ? value : undefined;
}
