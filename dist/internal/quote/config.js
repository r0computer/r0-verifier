// Modified by r0, 2026
/** Reference values for a config-pinned runtime: the platform policy and the runtime's launch measurements. */
import { parseRegister } from "../../measurement.js";
import { PLATFORM_SEV_SNP, PLATFORM_TDX } from "../policy/artifact.js";
import { tdxRegisters } from "../runtime/manifest.js";
import { applyPins, resolvePolicy } from "./resolve.js";
/** The registers that the runtime fixes on `platform`: its launch measurement, or its five TDX registers. */
export function configCode(r, platform) {
    if (r.runtime.snpLaunch === undefined || r.runtime.tdxLaunch === undefined) {
        throw new Error("complete runtime endorsements are required");
    }
    switch (platform) {
        case PLATFORM_SEV_SNP:
            return { platform: PLATFORM_SEV_SNP, launch: register("runtime SNP launch measurement", r.runtime.snpLaunch.measurement) };
        case PLATFORM_TDX: {
            const [mrtd, rtmr0, rtmr1, rtmr2, rtmr3] = tdxRegisters(r.runtime.tdxLaunch).map((value, i) => register(`runtime TDX register ${i}`, value));
            return { platform: PLATFORM_TDX, mrtd, rtmr0, rtmr1, rtmr2, rtmr3 };
        }
        default:
            throw new Error(`unsupported platform ${JSON.stringify(platform)}`);
    }
}
/**
 * SEV-SNP: the policy must declare no host_data, and the launch measurement
 * comes from the manifest. TDX: the policy must declare no platform
 * measurements, MRCONFIGID is the config hash, and all five registers come
 * from the manifest. Then pins apply.
 */
export function resolveConfig(r, q, pins) {
    if (r.runtime.snpLaunch === undefined || r.runtime.tdxLaunch === undefined) {
        throw new Error("complete runtime endorsements are required");
    }
    if (r.hash.length !== 32)
        throw new Error("config hash must be 32 bytes");
    const { policy, policyName } = resolvePolicy(r.endorsements, q);
    let hostData = new Uint8Array(32);
    const configId = new Uint8Array(48);
    switch (q.platform) {
        case PLATFORM_SEV_SNP: {
            if (policy.sevSnp.hostData !== "")
                throw new Error("config runtime cannot be combined with platform host_data");
            hostData = r.hash.slice();
            break;
        }
        case PLATFORM_TDX: {
            if ((policy.tdx.platformMeasurements ?? []).length !== 0) {
                throw new Error("config runtime cannot be combined with platform_measurements");
            }
            configId.set(r.hash);
            break;
        }
        default:
            throw new Error(`unsupported platform ${JSON.stringify(q.platform)}`);
    }
    const code = configCode(r, q.platform);
    const expected = applyPins(code, q.platform, pins);
    return { policy, policyName, platformMeasurementName: "", code, expected, hostData, configId };
}
function register(label, hex) {
    try {
        return parseRegister(hex);
    }
    catch (err) {
        throw new Error(`${label}: ${err.message}`);
    }
}
