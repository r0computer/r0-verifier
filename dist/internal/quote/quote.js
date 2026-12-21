// Modified by r0, 2026
/**
 * CPU quotes, in three phases: authenticate the hardware signature chain to
 * the vendor root from document-carried collateral alone; assemble the
 * complete expected state from reference values, caller pins and the
 * document's bound REPORT_DATA; validate the quote against it in one
 * comparison.
 */
import { SEV_SNP_REPORT_V1_FORMAT, TDX_QUOTE_V1_FORMAT } from "../../document/document.js";
import { cloneExpected, cloneMeasurement } from "../../measurement.js";
import { PLATFORM_SEV_SNP, PLATFORM_TDX } from "../policy/artifact.js";
import { bytesEqual } from "../x509/certificate.js";
import { configCode, resolveConfig } from "./config.js";
import { legacyCode, resolveLegacy } from "./legacy.js";
import { applyPins, complete, resolvePolicy } from "./resolve.js";
import { assembleSev, authenticateSev, validateSev } from "./sev/authenticate.js";
import { assembleTdx, authenticateTdx, validateTdx } from "./tdx/authenticate.js";
export { applyPins, complete, resolvePolicy };
/**
 * The registers that `refs` fix on the platform that `evidenceFormat` names,
 * or undefined if the format names no platform or `refs` fix nothing usable
 * on it. It reads only `refs`, which provenance authenticated, so it is
 * known before the quote is authenticated; the format, which the quote has
 * not yet proven, only selects the platform.
 */
export function codeMeasurement(refs, evidenceFormat) {
    let platform;
    switch (evidenceFormat) {
        case SEV_SNP_REPORT_V1_FORMAT:
            platform = PLATFORM_SEV_SNP;
            break;
        case TDX_QUOTE_V1_FORMAT:
            platform = PLATFORM_TDX;
            break;
        default:
            return undefined;
    }
    try {
        return cloneExpected(refs.kind === "legacy" ? legacyCode(refs, platform) : configCode(refs, platform));
    }
    catch {
        return undefined;
    }
}
/**
 * An assembly failure that came after every expected register was
 * resolved. It carries them, so that a caller can report them next to the
 * rejection, and its message and `cause` are those of the failure.
 */
export class ResolvedError extends Error {
    constructor(expected, cause) {
        super(cause instanceof Error ? cause.message : String(cause));
        this.name = "ResolvedError";
        this.expected = expected;
        this.cause = cause;
    }
}
/**
 * Authenticates the CPU evidence's signature chain to the vendor root,
 * checking collateral validity at `now`. Requires the VCEK and CRL for an
 * SEV-SNP report, or PCS collateral for a TDX quote.
 */
export async function authenticate(evidence, endorsements, now, opts) {
    switch (evidence.format) {
        case SEV_SNP_REPORT_V1_FORMAT: {
            // A document is single-request: missing collateral rejects rather than
            // being fetched.
            if (endorsements.amdVcek === undefined)
                throw new Error("no amd-vcek endorsement collateral for the cpu");
            if (endorsements.amdCrl === undefined)
                throw new Error("no amd-crl endorsement collateral for the cpu");
            const q = await authenticateSev({
                report: evidence.report,
                vcekDer: endorsements.amdVcek.vcekDer,
                certChainPem: endorsements.amdVcek.certChainPem,
                crlDer: endorsements.amdCrl.crlDer,
            }, now, { dangerousTestOnlyRoot: opts?.dangerousTestOnlyRoots?.amd });
            return {
                platform: PLATFORM_SEV_SNP,
                expiresAt: q.expiresAt,
                identity: q.identity,
                measurement: cloneMeasurement(q.measurement),
                evidence: { format: evidence.format, report: evidence.report.slice() },
                sev: q,
            };
        }
        case TDX_QUOTE_V1_FORMAT: {
            if (endorsements.intelPcs === undefined)
                throw new Error("no intel-pcs endorsement collateral for the cpu");
            const intel = opts?.dangerousTestOnlyRoots?.intel;
            const q = await authenticateTdx({ quote: evidence.report, pcs: endorsements.intelPcs.responses }, now, intel === undefined ? undefined : { dangerousTestOnlyRoot: intel });
            return {
                platform: PLATFORM_TDX,
                expiresAt: q.expiresAt,
                identity: q.identity,
                measurement: q.measurement,
                evidence: { format: evidence.format, report: evidence.report.slice() },
                tdx: q,
            };
        }
        default:
            throw new Error(`unsupported cpu_evidence format ${JSON.stringify(evidence.format)}`);
    }
}
/**
 * Resolves the reference values for the quote, applies the caller's pins
 * (filling open registers; conflicting with a fixed one, or pinning the
 * other platform, rejects), requires every register to be set, and builds
 * the platform's expectations with the document's bound REPORT_DATA.
 *
 * `doc` must come from `document.parse`, so its expected REPORT_DATA was
 * recomputed from the caller's nonce, and `q` must be the quote
 * authenticated from that document's own CPU evidence: a quote is never
 * appraised against another document's challenge.
 */
export async function assemble(doc, refs, pins, q) {
    return assembleWith(refs, pins, reportDataOf(doc, q), q);
}
function reportDataOf(doc, q) {
    // The first check requires a document bound to the caller's challenge;
    // the second requires the quote to be this document's own CPU evidence.
    // The verifier never fails either, so failing one is a caller bug, and the
    // document is rejected.
    const reportData = doc.expectedReportData();
    if (reportData === undefined)
        throw new Error("a document checked by document.parse is required");
    const evidence = doc.cpuEvidence();
    if (evidence.format !== q.evidence.format || !bytesEqual(evidence.report, q.evidence.report)) {
        throw new Error("authenticated quote is not this document's CPU evidence");
    }
    return reportData;
}
/**
 * `assemble` against an explicit REPORT_DATA. A failure after every
 * expected register was resolved is a {@link ResolvedError}.
 */
export async function assembleWith(refs, pins, reportData, q) {
    const resolved = refs.kind === "legacy" ? resolveLegacy(refs, q, pins) : resolveConfig(refs, q, pins);
    const expected = complete(resolved.expected);
    try {
        return assembleResolved(resolved, expected, reportData, q);
    }
    catch (err) {
        throw new ResolvedError(expected, err);
    }
}
/** `assembleWith` once every expected register is resolved. */
function assembleResolved(resolved, expected, reportData, q) {
    const assembled = {
        codeMeasurement: resolved.code,
        expected,
        policyName: resolved.policyName,
        platformMeasurementName: resolved.platformMeasurementName,
        quote: q,
    };
    switch (expected.platform) {
        case PLATFORM_SEV_SNP: {
            if (q.platform !== PLATFORM_SEV_SNP || q.sev === undefined) {
                throw new Error(`expected an SEV-SNP measurement for a ${q.platform} quote`);
            }
            const policy = resolved.policy.sevSnp;
            if (policy === undefined)
                throw new Error("resolved policy has no sev_snp block");
            return { ...assembled, sev: assembleSev(policy, q.sev, expected.launch, reportData, resolved.hostData) };
        }
        case PLATFORM_TDX: {
            if (q.platform !== PLATFORM_TDX || q.tdx === undefined) {
                throw new Error(`expected a TDX measurement for a ${q.platform} quote`);
            }
            const policy = resolved.policy.tdx;
            if (policy === undefined)
                throw new Error("resolved policy has no tdx block");
            return { ...assembled, tdx: assembleTdx(policy, q.tdx, expected, reportData, resolved.configId) };
        }
    }
}
/** Validates the authenticated quote against the assembled expectations in one comparison. */
export async function validate(p) {
    switch (p.quote.platform) {
        case PLATFORM_SEV_SNP:
            if (p.sev === undefined || p.quote.sev === undefined)
                throw new Error("assembled policy has no SEV-SNP expectations");
            validateSev(p.sev, p.quote.sev);
            return;
        case PLATFORM_TDX:
            if (p.tdx === undefined || p.quote.tdx === undefined)
                throw new Error("assembled policy has no TDX expectations");
            validateTdx(p.tdx, p.quote.tdx);
            return;
        default:
            throw new Error(`unsupported platform ${JSON.stringify(p.quote.platform)}`);
    }
}
