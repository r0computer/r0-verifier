// Modified by r0, 2026
/** Small byte helpers shared across the verifier. WebCrypto only; no node: imports. */
/** `b` as lowercase hex, two digits per byte. */
export declare function toHex(b: Uint8Array): string;
/**
 * The bytes that `s` spells in lowercase hex: the form {@link toHex}
 * writes. Only lowercase digits of even length are accepted; anything else
 * throws a plain `Error`.
 */
export declare function fromHex(s: string): Uint8Array;
export declare function concat(...parts: Uint8Array[]): Uint8Array;
export declare function utf8(s: string): Uint8Array;
export declare function sha256(data: Uint8Array): Promise<Uint8Array>;
