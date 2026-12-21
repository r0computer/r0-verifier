// Modified by r0, 2026
/** Size in bytes of every measurement register (SNP launch, TDX MRTD/RTMRs). */
export const REGISTER_SIZE = 48;
/** Lowercase hex encoding of a register. */
export function registerHex(r) {
    let s = "";
    for (const b of r)
        s += b.toString(16).padStart(2, "0");
    return s;
}
const copy = (r) => r.slice();
const copyOpt = (r) => r?.slice();
/**
 * @internal A deep copy sharing no register buffers with the original and
 * carrying only the registers; the verifier copies its inputs and the facts
 * it hands out this way. Not exported from the package entry.
 */
export function cloneMeasurement(m) {
    switch (m.platform) {
        case "sev-snp":
            return { platform: "sev-snp", launch: copy(m.launch) };
        case "tdx":
            return {
                platform: "tdx",
                mrtd: copy(m.mrtd),
                rtmr0: copy(m.rtmr0),
                rtmr1: copy(m.rtmr1),
                rtmr2: copy(m.rtmr2),
                rtmr3: copy(m.rtmr3),
            };
    }
}
/** @internal A deep copy sharing no register buffers with the original; unset registers stay unset. Not exported from the package entry. */
export function cloneExpected(e) {
    switch (e.platform) {
        case "sev-snp":
            return { platform: "sev-snp", launch: copyOpt(e.launch) };
        case "tdx":
            return {
                platform: "tdx",
                mrtd: copyOpt(e.mrtd),
                rtmr0: copyOpt(e.rtmr0),
                rtmr1: copyOpt(e.rtmr1),
                rtmr2: copyOpt(e.rtmr2),
                rtmr3: copyOpt(e.rtmr3),
            };
    }
}
const TDX_LABELS = ["MRTD", "RTMR0", "RTMR1", "RTMR2", "RTMR3"];
/** Decodes a register from hex in either case. Throws on bad hex or length. */
export function parseRegister(s) {
    if (s.length !== 2 * REGISTER_SIZE) {
        throw new Error(`register must be ${2 * REGISTER_SIZE} hex characters, got ${s.length}`);
    }
    if (!/^[0-9a-fA-F]*$/.test(s))
        throw new Error("register is not hex");
    const r = new Uint8Array(REGISTER_SIZE);
    for (let i = 0; i < REGISTER_SIZE; i++)
        r[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
    return r;
}
/** One register, or undefined for "". */
function parseExpectedRegister(label, value) {
    if (value === "")
        return undefined;
    try {
        return parseRegister(value);
    }
    catch (err) {
        throw new Error(`${label}: ${err.message}`);
    }
}
/** Parses an SEV-SNP expectation; "" leaves the launch register unconstrained. */
export function parseExpectedSevSnp(launch) {
    return { platform: "sev-snp", launch: parseExpectedRegister("Launch", launch) };
}
/** Parses a TDX expectation; "" leaves that register unconstrained. */
export function parseExpectedTdx(mrtd, rtmr0, rtmr1, rtmr2, rtmr3) {
    const [m, r0, r1, r2, r3] = [mrtd, rtmr0, rtmr1, rtmr2, rtmr3].map((v, i) => parseExpectedRegister(TDX_LABELS[i], v));
    return { platform: "tdx", mrtd: m, rtmr0: r0, rtmr1: r1, rtmr2: r2, rtmr3: r3 };
}
/** Human-readable form: the platform name, then one labeled register per line, "any" if unset. */
export function formatMeasurement(m) {
    const [platform, labels, registers] = m.platform === "sev-snp"
        ? ["SEV-SNP", ["Launch"], [m.launch]]
        : ["TDX", TDX_LABELS, [m.mrtd, m.rtmr0, m.rtmr1, m.rtmr2, m.rtmr3]];
    let out = platform;
    registers.forEach((r, i) => {
        out += `\n${labels[i].padEnd(6)} ${r === undefined ? "any" : registerHex(r)}`;
    });
    return out;
}
