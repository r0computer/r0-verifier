// Modified by r0, 2026
/**
 * The document's collateral array: untrusted transport for vendor
 * endorsements, reference values and freshness proofs. Every entry is
 * authenticated by its own signature chain later; decoding only checks shape.
 */
import { arr, object, raw, str } from "../../internal/json/decode.js";
import { JsonError } from "../../internal/json/index.js";
import { decodeConfigEndorsement } from "./config.js";
import { CONTAINER_PROVENANCE_V1_FORMAT, decodeContainerProvenance } from "./container.js";
import { decodeRuntime, PLATFORM_ID, RUNTIME_ID, RUNTIME_V1_FORMAT } from "./runtime.js";
import { decodeAmdCrl, decodeAmdVcek } from "./sev.js";
import { decodeFreshness, decodeSigstoreRef } from "./sigstore.js";
import { decodeIntelPcs } from "./tdx.js";
export const FORMAT_V2 = "https://tinfoil.sh/predicate/attestation-collaterals/v2";
export const FORMAT_V3 = "https://tinfoil.sh/predicate/attestation-collaterals/v3";
export const AMD_VCEK_V1_FORMAT = "https://tinfoil.sh/collateral/amd-vcek/v1";
export const AMD_CRL_V1_FORMAT = "https://tinfoil.sh/collateral/amd-crl/v1";
export const INTEL_PCS_V1_FORMAT = "https://tinfoil.sh/collateral/intel-pcs/v1";
export const NVIDIA_GPU_V1_FORMAT = "https://tinfoil.sh/collateral/nvidia-gpu/v1";
export const SIGSTORE_CODE_V1_FORMAT = "https://tinfoil.sh/collateral/sigstore-code/v1";
export const SIGSTORE_PLATFORM_V1_FORMAT = "https://tinfoil.sh/collateral/sigstore-platform/v1";
export const SIGSTORE_FRESHNESS_V1_FORMAT = "https://tinfoil.sh/collateral/sigstore-freshness/v1";
export const ARTIFACT_FRESHNESS_V1_FORMAT = "https://tinfoil.sh/collateral/artifact-freshness/v1";
export const CONFIG_ENDORSEMENT_V1_FORMAT = "https://tinfoil.sh/collateral/config-endorsement/v1";
/** A config endorsement that may carry a registry issuer certificate and omit the config bytes. */
export const CONFIG_ENDORSEMENT_V2_FORMAT = "https://tinfoil.sh/collateral/config-endorsement/v2";
export const CONFIG_V1_FORMAT = "https://tinfoil.sh/collateral/config/v1";
export const ROLE_ENDORSEMENT = "endorsement";
export const ROLE_REFERENCE_VALUES = "reference-values";
export const SUBJECT_CPU = "cpu";
export const FRESHNESS_ID_CODE = "code-freshness";
export const FRESHNESS_ID_PLATFORM = "platform-freshness";
export const FRESHNESS_ID_RUNTIME = "runtime-freshness";
export const CONFIG_ID = "tinfoil-config";
/** Thrown (or wrapped) when a required collateral entry is absent. */
export class NotFoundError extends Error {
    constructor(what) {
        super(`collateral entry not found: ${what}`);
        this.name = "NotFoundError";
    }
}
/**
 * Decodes the wire array into entries; an entry with a member outside the
 * known set rejects. null decodes as no entries.
 */
export function decodeEntries(v) {
    if (v === undefined || v === null)
        return [];
    if (!Array.isArray(v))
        throw new JsonError("collateral must be an array");
    return v.map((item) => {
        const o = object(item, "collateral entry", ["id", "role", "format", "subjects", "data"]);
        const subjects = arr(o, "subjects")?.map((s) => {
            if (s === null)
                return "";
            if (typeof s !== "string")
                throw new JsonError("collateral subjects must be strings");
            return s;
        });
        return { id: str(o, "id"), role: str(o, "role"), format: str(o, "format"), subjects, data: raw(o, "data") };
    });
}
/** The formats a config entry may carry. */
const CONFIG_FORMATS = [CONFIG_ENDORSEMENT_V1_FORMAT, CONFIG_ENDORSEMENT_V2_FORMAT, CONFIG_V1_FORMAT];
/**
 * Validates every entry's shape, decodes known role+format pairs, and
 * enforces reserved ids. An entry with no decoder for its role and format is
 * shape-checked and dropped. An endorsement entry serves the CPU only when its
 * subjects include "cpu".
 */
export function decode(entries) {
    validate(entries);
    const cpu = {};
    const freshness = new Map();
    const containers = new Map();
    let sigstoreCode;
    let sigstorePlatform;
    let config;
    let runtime;
    let configPlatform;
    let platformCount = 0;
    for (const entry of entries) {
        const forCpu = entry.subjects?.includes(SUBJECT_CPU) ?? false;
        if (entry.id === PLATFORM_ID || entry.format === SIGSTORE_PLATFORM_V1_FORMAT)
            platformCount++;
        if (entry.id === CONFIG_ID || CONFIG_FORMATS.includes(entry.format)) {
            if (entry.id !== CONFIG_ID || !CONFIG_FORMATS.includes(entry.format) || entry.role !== ROLE_REFERENCE_VALUES) {
                throw new Error(`conflicting collateral entry for "${CONFIG_ID}"`);
            }
            config = decodeConfigEndorsement(entry);
        }
        else if (entry.id === RUNTIME_ID || entry.format === RUNTIME_V1_FORMAT) {
            if (entry.id !== RUNTIME_ID || entry.format !== RUNTIME_V1_FORMAT || entry.role !== ROLE_REFERENCE_VALUES) {
                throw new Error(`conflicting collateral entry for "${RUNTIME_ID}"`);
            }
            runtime = decodeRuntime(entry);
        }
        else if (entry.format === ARTIFACT_FRESHNESS_V1_FORMAT || entry.id === FRESHNESS_ID_RUNTIME) {
            if ((entry.id !== FRESHNESS_ID_PLATFORM && entry.id !== FRESHNESS_ID_RUNTIME) ||
                entry.format !== ARTIFACT_FRESHNESS_V1_FORMAT ||
                entry.role !== ROLE_REFERENCE_VALUES) {
                throw new Error(`conflicting artifact freshness collateral "${entry.id}"`);
            }
            freshness.set(entry.id, decodeFreshness(entry));
        }
        else if (entry.role === ROLE_ENDORSEMENT && entry.format === AMD_VCEK_V1_FORMAT) {
            const v = decodeAmdVcek(entry);
            if (forCpu && cpu.amdVcek === undefined)
                cpu.amdVcek = v;
        }
        else if (entry.role === ROLE_ENDORSEMENT && entry.format === AMD_CRL_V1_FORMAT) {
            const v = decodeAmdCrl(entry);
            if (forCpu && cpu.amdCrl === undefined)
                cpu.amdCrl = v;
        }
        else if (entry.role === ROLE_ENDORSEMENT && entry.format === INTEL_PCS_V1_FORMAT) {
            const v = decodeIntelPcs(entry);
            if (forCpu && cpu.intelPcs === undefined)
                cpu.intelPcs = v;
        }
        else if (entry.role === ROLE_REFERENCE_VALUES && entry.format === SIGSTORE_CODE_V1_FORMAT) {
            const v = decodeSigstoreRef(entry);
            sigstoreCode ?? (sigstoreCode = v);
        }
        else if (entry.role === ROLE_REFERENCE_VALUES && entry.format === SIGSTORE_PLATFORM_V1_FORMAT) {
            const v = decodeSigstoreRef(entry);
            sigstorePlatform ?? (sigstorePlatform = v);
            if (entry.id === PLATFORM_ID)
                configPlatform = v;
        }
        else if (entry.role === ROLE_REFERENCE_VALUES && entry.format === CONTAINER_PROVENANCE_V1_FORMAT) {
            const v = decodeContainerProvenance(entry);
            if (!containers.has(v.digest))
                containers.set(v.digest, v.bundle);
        }
        else if (entry.role === ROLE_REFERENCE_VALUES && entry.format === SIGSTORE_FRESHNESS_V1_FORMAT) {
            // validate already rejected duplicate ids.
            freshness.set(entry.id, decodeFreshness(entry));
        }
    }
    return { cpu, sigstoreCode, sigstorePlatform, config, runtime, freshness, containers, platformCount, configPlatform };
}
function validate(entries) {
    const seen = new Set();
    entries.forEach((entry, i) => {
        if (entry.id === "" || entry.format === "")
            throw new Error(`collateral entry ${i} is incomplete`);
        if (seen.has(entry.id))
            throw new Error(`duplicate collateral entry id "${entry.id}"`);
        seen.add(entry.id);
        if (entry.role !== ROLE_ENDORSEMENT && entry.role !== ROLE_REFERENCE_VALUES) {
            throw new Error(`collateral entry "${entry.id}" has unknown role "${entry.role}"`);
        }
        // Every entry's data must be exactly one JSON object, known format or not.
        if (!(entry.data instanceof Map)) {
            throw new Error(`collateral entry "${entry.id}" data is not a valid JSON object`);
        }
    });
}
/**
 * Strictly decodes an entry's data object with the given member set (any
 * other member rejects) and reads its fields with `read`. Any shape or type
 * error from either step carries the entry's context.
 */
export function unmarshalData(entry, label, known, read) {
    try {
        return read(object(entry.data ?? null, `${label} data`, known));
    }
    catch (err) {
        throw new Error(`parsing ${label} collateral entry "${entry.id}": ${err.message}`);
    }
}
/** The single config-platform reference (id "platform"). */
export function configPlatform(set) {
    if (set.platformCount === 0)
        throw new NotFoundError("no platform reference-values entry");
    if (set.platformCount !== 1 || set.configPlatform === undefined) {
        throw new Error("conflicting platform collateral for config verification");
    }
    return set.configPlatform;
}
