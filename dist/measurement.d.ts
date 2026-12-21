// Modified by r0, 2026
/** Size in bytes of every measurement register (SNP launch, TDX MRTD/RTMRs). */
export declare const REGISTER_SIZE = 48;
/** A 48-byte measurement register. */
export type Register = Uint8Array;
/** An AMD SEV-SNP launch measurement. */
export interface SevSnpMeasurement {
    readonly platform: "sev-snp";
    readonly launch: Register;
}
/** An Intel TDX build-time measurement and its four runtime registers. */
export interface TdxMeasurement {
    readonly platform: "tdx";
    readonly mrtd: Register;
    readonly rtmr0: Register;
    readonly rtmr1: Register;
    readonly rtmr2: Register;
    readonly rtmr3: Register;
}
/** The registers a CPU measured at launch. */
export type Measurement = SevSnpMeasurement | TdxMeasurement;
/** Constrains an SEV-SNP launch measurement; `undefined` is unconstrained. */
export interface ExpectedSevSnp {
    readonly platform: "sev-snp";
    readonly launch?: Register;
}
/** Constrains a TDX measurement register by register; `undefined` is unconstrained. */
export interface ExpectedTdx {
    readonly platform: "tdx";
    readonly mrtd?: Register;
    readonly rtmr0?: Register;
    readonly rtmr1?: Register;
    readonly rtmr2?: Register;
    readonly rtmr3?: Register;
}
/** A set of registers a measurement must match: a release's fixed registers or a caller's pins. */
export type Expected = ExpectedSevSnp | ExpectedTdx;
/** Lowercase hex encoding of a register. */
export declare function registerHex(r: Register): string;
/** Decodes a register from hex in either case. Throws on bad hex or length. */
export declare function parseRegister(s: string): Register;
/** Parses an SEV-SNP expectation; "" leaves the launch register unconstrained. */
export declare function parseExpectedSevSnp(launch: string): ExpectedSevSnp;
/** Parses a TDX expectation; "" leaves that register unconstrained. */
export declare function parseExpectedTdx(mrtd: string, rtmr0: string, rtmr1: string, rtmr2: string, rtmr3: string): ExpectedTdx;
/** Human-readable form: the platform name, then one labeled register per line, "any" if unset. */
export declare function formatMeasurement(m: Measurement | Expected): string;
