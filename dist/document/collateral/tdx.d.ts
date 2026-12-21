// Modified by r0, 2026
import { type Entry } from "./collateral.js";
/** One captured Intel PCS response, replayed offline during quote verification. */
export interface PcsResponse {
    readonly url: string;
    /** Kept because Intel delivers issuer chains in response headers. Undefined for JSON null/absent. */
    readonly headers?: ReadonlyMap<string, readonly string[]>;
    readonly body: Uint8Array;
}
/** Captured Intel PCS responses. */
export interface IntelPcs {
    readonly responses: readonly PcsResponse[];
}
export declare function decodeIntelPcs(entry: Entry): IntelPcs;
