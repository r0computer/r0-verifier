// Modified by r0, 2026
import { type Entry } from "./collateral.js";
/** Decoded amd-vcek collateral; the chain is ASK then ARK. */
export interface AmdVcek {
    readonly vcekDer: Uint8Array;
    readonly certChainPem: string;
}
/** Decoded amd-crl collateral. */
export interface AmdCrl {
    readonly crlDer: Uint8Array;
}
export declare function decodeAmdVcek(entry: Entry): AmdVcek;
export declare function decodeAmdCrl(entry: Entry): AmdCrl;
