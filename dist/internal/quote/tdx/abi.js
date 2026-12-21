// Modified by r0, 2026
import { pemBlocks } from "../../x509/der.js";
export const QUOTE_VERSION = 4;
export const ATTESTATION_KEY_TYPE_ECDSA_P256 = 2;
export const TEE_TYPE_TDX = 0x00000081;
const MIN_QUOTE_SIZE = 0x3fc;
const HEADER_SIZE = 48;
const BODY_SIZE = 584;
const SIGNED_SIZE = HEADER_SIZE + BODY_SIZE;
const SIGNATURE_SIZE = 64;
const ATTESTATION_KEY_SIZE = 64;
const QE_REPORT_SIZE = 384;
const CERTIFICATION_HEADER_SIZE = 6;
const QE_REPORT_CERTIFICATION_DATA_TYPE = 6;
const PCK_CERT_CHAIN_DATA_TYPE = 5;
export const REGISTER_SIZE = 48;
export const REPORT_DATA_SIZE = 64;
export const TEE_TCB_SVN_SIZE = 16;
export const QE_VENDOR_ID_SIZE = 16;
class Reader {
    constructor(bytes, what) {
        this.bytes = bytes;
        this.what = what;
        this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    }
    need(at, n) {
        if (at < 0 || n < 0 || at + n > this.bytes.length)
            throw new Error(`${this.what} is truncated`);
    }
    u16(at) {
        this.need(at, 2);
        return this.view.getUint16(at, true);
    }
    u32(at) {
        this.need(at, 4);
        return this.view.getUint32(at, true);
    }
    slice(at, n) {
        this.need(at, n);
        return this.bytes.slice(at, at + n);
    }
}
/** Decodes a version 4 quote with QE report certification data (type 6) wrapping a PCK chain (type 5); other versions and types reject. */
export function parseQuote(bytes) {
    const r = new Reader(bytes, "TDX quote");
    const version = r.u16(0);
    if (version !== QUOTE_VERSION)
        throw new Error(`unsupported TDX quote version ${version}`);
    if (bytes.length < MIN_QUOTE_SIZE)
        throw new Error(`TDX quote is ${bytes.length} bytes, shorter than the minimum ${MIN_QUOTE_SIZE}`);
    const header = {
        version,
        attestationKeyType: r.u16(2),
        teeType: r.u32(4),
        pceSvn: r.slice(8, 2),
        qeSvn: r.slice(10, 2),
        qeVendorId: r.slice(12, QE_VENDOR_ID_SIZE),
        userData: r.slice(28, 20),
    };
    if (header.attestationKeyType !== ATTESTATION_KEY_TYPE_ECDSA_P256) {
        throw new Error(`unsupported TDX attestation key type ${header.attestationKeyType}`);
    }
    if (header.teeType !== TEE_TYPE_TDX)
        throw new Error(`TEE type 0x${header.teeType.toString(16)} is not TDX`);
    const b = HEADER_SIZE;
    const body = {
        teeTcbSvn: r.slice(b, TEE_TCB_SVN_SIZE),
        mrSeam: r.slice(b + 0x10, 48),
        mrSignerSeam: r.slice(b + 0x40, 48),
        seamAttributes: r.slice(b + 0x70, 8),
        tdAttributes: r.slice(b + 0x78, 8),
        xfam: r.slice(b + 0x80, 8),
        mrTd: r.slice(b + 0x88, REGISTER_SIZE),
        mrConfigId: r.slice(b + 0xb8, 48),
        mrOwner: r.slice(b + 0xe8, 48),
        mrOwnerConfig: r.slice(b + 0x118, 48),
        rtmrs: [r.slice(b + 0x148, REGISTER_SIZE), r.slice(b + 0x178, REGISTER_SIZE), r.slice(b + 0x1a8, REGISTER_SIZE), r.slice(b + 0x1d8, REGISTER_SIZE)],
        reportData: r.slice(b + 0x208, REPORT_DATA_SIZE),
    };
    const signedDataSize = r.u32(SIGNED_SIZE);
    const signedStart = SIGNED_SIZE + 4;
    if (bytes.length - signedStart < signedDataSize) {
        throw new Error(`TDX quote declares ${signedDataSize} bytes of signature data but carries ${bytes.length - signedStart}`);
    }
    const signed = new Reader(bytes.subarray(signedStart, signedStart + signedDataSize), "TDX quote signature data");
    const extraBytes = bytes.slice(signedStart + signedDataSize);
    const signature = signed.slice(0, SIGNATURE_SIZE);
    const attestationKey = signed.slice(SIGNATURE_SIZE, ATTESTATION_KEY_SIZE);
    const certAt = SIGNATURE_SIZE + ATTESTATION_KEY_SIZE;
    const certType = signed.u16(certAt);
    const certSize = signed.u32(certAt + 2);
    if (certType !== QE_REPORT_CERTIFICATION_DATA_TYPE) {
        throw new Error(`TDX quote certification data is type ${certType}, expected ${QE_REPORT_CERTIFICATION_DATA_TYPE} (QE report)`);
    }
    const certData = signed.bytes.subarray(certAt + CERTIFICATION_HEADER_SIZE);
    if (certData.length !== certSize) {
        throw new Error(`TDX quote certification data is ${certData.length} bytes, declared ${certSize}`);
    }
    const cert = new Reader(certData, "TDX quote QE report certification data");
    const qeReport = parseQeReport(cert.slice(0, QE_REPORT_SIZE));
    const qeReportSignature = cert.slice(QE_REPORT_SIZE, SIGNATURE_SIZE);
    const authAt = QE_REPORT_SIZE + SIGNATURE_SIZE;
    const authSize = cert.u16(authAt);
    const qeAuthData = cert.slice(authAt + 2, authSize);
    const chainAt = authAt + 2 + authSize;
    const chainType = cert.u16(chainAt);
    const chainSize = cert.u32(chainAt + 2);
    if (chainType !== PCK_CERT_CHAIN_DATA_TYPE) {
        throw new Error(`TDX quote QE certification data is type ${chainType}, expected ${PCK_CERT_CHAIN_DATA_TYPE} (PCK certificate chain)`);
    }
    const chain = certData.subarray(chainAt + CERTIFICATION_HEADER_SIZE);
    if (chain.length !== chainSize)
        throw new Error(`TDX quote PCK certificate chain is ${chain.length} bytes, declared ${chainSize}`);
    return {
        header,
        body,
        signedBytes: bytes.slice(0, SIGNED_SIZE),
        signature,
        attestationKey,
        qeReport,
        qeReportSignature,
        qeAuthData,
        pckChainPem: chainText(chain),
        extraBytes,
    };
}
function parseQeReport(raw) {
    const r = new Reader(raw, "QE report");
    return {
        cpuSvn: r.slice(0, 16),
        miscSelect: r.u32(16),
        attributes: r.slice(0x30, 16),
        mrEnclave: r.slice(0x40, 32),
        mrSigner: r.slice(0x80, 32),
        isvProdId: r.u16(0x100),
        isvSvn: r.u16(0x102),
        reportData: r.slice(0x140, REPORT_DATA_SIZE),
        raw,
    };
}
/** The chain bytes as text; a single trailing NUL, which some quoting enclaves append, is dropped. */
function chainText(chain) {
    const end = chain.length > 0 && chain[chain.length - 1] === 0 ? chain.length - 1 : chain.length;
    let text = "";
    for (let i = 0; i < end; i++) {
        const c = chain[i];
        if (c === 0 || c > 0x7e || (c < 0x20 && c !== 0x0a && c !== 0x0d && c !== 0x09)) {
            throw new Error("TDX quote PCK certificate chain is not PEM text");
        }
        text += String.fromCharCode(c);
    }
    return text;
}
/** The three DER certificates of the chain PEM, leaf first; any other count rejects. */
export function pckChainDer(pem) {
    const blocks = pemBlocks(pem, "CERTIFICATE");
    if (blocks.length !== 3) {
        throw new Error(`PCK certificate chain carries ${blocks.length} certificates, expected 3 (leaf, intermediate, root)`);
    }
    return [blocks[0], blocks[1], blocks[2]];
}
