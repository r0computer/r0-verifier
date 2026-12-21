// Modified by r0, 2026
import { str } from "../../internal/json/decode.js";
import { decodeBase64 } from "../../internal/canonical.js";
import { unmarshalData } from "./collateral.js";
export function decodeAmdVcek(entry) {
    const data = unmarshalData(entry, "amd-vcek", ["vcek_der_base64", "cert_chain_pem"], (o) => ({
        vcekDerBase64: str(o, "vcek_der_base64"),
        certChainPem: str(o, "cert_chain_pem"),
    }));
    return {
        vcekDer: withEntry("amd-vcek", entry, () => decodeBase64("vcek_der_base64", data.vcekDerBase64)),
        certChainPem: data.certChainPem,
    };
}
export function decodeAmdCrl(entry) {
    const crl = unmarshalData(entry, "amd-crl", ["crl_der_base64"], (o) => str(o, "crl_der_base64"));
    return { crlDer: withEntry("amd-crl", entry, () => decodeBase64("crl_der_base64", crl)) };
}
function withEntry(label, entry, f) {
    try {
        return f();
    }
    catch (err) {
        throw new Error(`${label} collateral entry "${entry.id}": ${err.message}`);
    }
}
