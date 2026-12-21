// Modified by r0, 2026
import { AMD_GENOA_CERT_CHAIN_PEM } from "../../../trust/amd-genoa-chain.js";
import { AMD_TURIN_CERT_CHAIN_PEM } from "../../../trust/amd-turin-chain.js";
import { parseCertificate, X509Error } from "../../x509/certificate.js";
import { isRevoked, parseRevocationList, verifyRevocationList } from "../../x509/crl.js";
import { DerError } from "../../x509/der.js";
import { identity } from "./identity.js";
import { parseReport, PRODUCT_GENOA, PRODUCT_TURIN, productLine, SIGNATURE_ALGO_ECDSA_P384_SHA384, SIGNER_VCEK, signatureRaw, signedBytes, } from "./report.js";
import { checkCertChainShape, checkVcekShape, parseAmdRoots, verifyVcekChain } from "./vcek.js";
export { PRODUCT_GENOA, PRODUCT_TURIN, REPORT_SIZE, parseReport, productLine } from "./report.js";
export { assembleSev, validateSev } from "./expectations.js";
const message = (err) => (err instanceof Error ? err.message : String(err));
/** The pinned ASK and ARK for a product line, or the injected replacement. */
function trustedRoots(product, override) {
    let pem;
    if (override !== undefined) {
        pem = new TextDecoder().decode(override);
    }
    else {
        switch (product) {
            case PRODUCT_GENOA:
                pem = AMD_GENOA_CERT_CHAIN_PEM;
                break;
            case PRODUCT_TURIN:
                pem = AMD_TURIN_CERT_CHAIN_PEM;
                break;
        }
    }
    try {
        return parseAmdRoots(pem);
    }
    catch (err) {
        throw new Error(`parsing AMD ${product} root certificates: ${message(err)}`);
    }
}
async function verifyReportSignature(reportBytes, report, vcek) {
    if (report.signatureAlgo !== SIGNATURE_ALGO_ECDSA_P384_SHA384)
        throw new Error(`unknown SignatureAlgo: ${report.signatureAlgo}`);
    const raw = signatureRaw(report);
    let ok = false;
    try {
        const key = await crypto.subtle.importKey("spki", vcek.spki, { name: "ECDSA", namedCurve: "P-384" }, false, ["verify"]);
        ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-384" }, key, raw, signedBytes(reportBytes));
    }
    catch {
        ok = false;
    }
    if (!ok)
        throw new Error("report signature verification error: signature does not verify under the VCEK");
}
/**
 * Authenticates a report at `now`: the VCEK and CRL are present and the
 * ASK+ARK chain well formed; the CRL is current; the report parses and names
 * a supported product; the VCEK has the KDS shape for that product and
 * chains to the pinned (or injected) roots; the CRL is the product root's and
 * revokes neither the signing key nor the VCEK; the report is VCEK-signed and
 * its signature verifies; CHIP_ID is not masked.
 */
export async function authenticateSev(evidence, now, opts) {
    if (Number.isNaN(now.getTime()))
        throw new Error("verification time is required");
    if (evidence.vcekDer.length === 0)
        throw new Error("amd-vcek collateral carries an empty VCEK");
    try {
        checkCertChainShape(evidence.certChainPem);
    }
    catch (err) {
        throw new Error(`amd-vcek collateral: ${message(err)}`);
    }
    if (evidence.crlDer.length === 0)
        throw new Error("amd-crl collateral carries an empty CRL");
    let crl;
    try {
        crl = parseRevocationList(evidence.crlDer);
    }
    catch (err) {
        throw new Error(`parsing amd-crl collateral: ${message(err)}`);
    }
    const t = now.getTime();
    if (t < crl.thisUpdate.getTime() || t > crl.nextUpdate.getTime()) {
        throw new Error(`amd-crl collateral is outside its validity window (this_update ${crl.thisUpdate.toISOString()}, next_update ${crl.nextUpdate.toISOString()})`);
    }
    let report;
    try {
        report = parseReport(evidence.report);
    }
    catch (err) {
        throw new Error(`failed to parse report: ${message(err)}`);
    }
    const product = productLine(report);
    const roots = trustedRoots(product, opts?.dangerousTestOnlyRoot);
    if (report.signer.signingKey !== SIGNER_VCEK)
        throw new Error("report is not VCEK-signed; only VCEK-signed reports are supported");
    let vcek;
    try {
        vcek = parseCertificate(evidence.vcekDer);
    }
    catch (err) {
        if (err instanceof X509Error || err instanceof DerError)
            throw new Error(`could not interpret VCEK DER bytes: ${err.message}`);
        throw err;
    }
    const exts = checkVcekShape(vcek, product);
    await verifyVcekChain(vcek, roots, now);
    try {
        await verifyRevocationList(crl, roots.ark, now);
    }
    catch (err) {
        throw new Error(`CRL is not the ${product} root's: ${message(err)}`);
    }
    if (isRevoked(crl, roots.ask.serialNumber))
        throw new Error("ASK was revoked");
    if (isRevoked(crl, vcek.serialNumber))
        throw new Error("VCEK was revoked");
    await verifyReportSignature(evidence.report, report, vcek);
    if (report.signer.maskChipKey)
        throw new Error("report masks CHIP_ID; masked platform identities are unsupported");
    return {
        expiresAt: new Date(Math.min(...[vcek.notAfter, roots.ask.notAfter, roots.ark.notAfter, crl.nextUpdate].map((t) => t.getTime()))),
        identity: identity(report.chipId),
        measurement: { platform: "sev-snp", launch: report.measurement.slice() },
        report,
        productLine: product,
        vcek: exts,
    };
}
