// Modified by r0, 2026
/**
 * Strict JSON: parsing that rejects what lenient parsers accept, and
 * serialization in canonical and compact forms.
 *
 * - invalid UTF-8 rejects, as does a leading byte-order mark;
 * - escaped surrogates must form a valid pair (`"\ud800"` rejects);
 * - duplicate member names reject at any depth, compared on decoded names;
 * - trailing data after the top-level value rejects;
 * - nesting deeper than 10000 levels rejects;
 * - numbers keep their source literal so u64 fields survive above 2^53;
 * - objects remember their source text, so a decoder can hand a member on
 *   as the exact text it was sent as (see {@link sourceText}).
 *
 * Parsing is JSON.parse plus checks: TextDecoder handles UTF-8, a scan over
 * the validated text rejects duplicates and keeps member order, number
 * literals and object spans, and a final walk rejects lone surrogates.
 * Unknown-member rejection depends on the member set each decoder expects, so
 * it lives in the decoders (see decode.ts), not here.
 */
/** A parsed JSON value. Objects are Maps so member names can't collide with Object.prototype. */
export type JsonValue = null | boolean | JsonNumber | string | readonly JsonValue[] | JsonObject;
export type JsonObject = ReadonlyMap<string, JsonValue>;
/** A JSON number, kept as its source literal. */
export declare class JsonNumber {
    readonly raw: string;
    constructor(raw: string);
    /**
     * The number as an integer, if the literal is one (no fraction or exponent) within ±(2^53-1).
     * "1.0" and "1e2" are not integers; "-0" is 0.
     */
    toSafeInteger(): number;
    /**
     * The number as an integer of any size, if the literal is one. "-0" yields 0n,
     * so unsigned fields, which reject any leading '-', must check `raw` for a
     * sign as well as range-checking the result.
     */
    toBigInt(): bigint;
    /**
     * The literal's float64 value: correctly rounded, underflow to ±0 is fine,
     * overflow to ±Inf is an error. Used by the provenance layer's protobuf
     * round-trip of the platform predicate.
     */
    toFloat64(): number;
}
/** A JSON syntax or strictness violation. */
export declare class JsonError extends Error {
    constructor(message: string);
}
/** Parses exactly one JSON value from UTF-8 bytes. Throws JsonError. */
export declare function strictParse(bytes: Uint8Array): JsonValue;
/**
 * The source text of an object {@link strictParse} produced: the span from
 * its opening to its closing brace, byte for byte as parsed, since the text
 * is a lossless decoding of valid UTF-8. Undefined for any other Map, such
 * as a copy from {@link cloneJsonValue} or one built by hand.
 */
export declare function sourceText(o: JsonObject): string | undefined;
/** Serializes a value in RFC 8785 canonical form: sorted members, minimal escaping, ES6 number formatting. */
export declare function canonicalize(value: JsonValue): Uint8Array;
/**
 * Serializes a value compactly, preserving member order and number literals.
 * Used by the provenance layer to hand bundles and statements to the Sigstore
 * library as bytes.
 */
export declare function serialize(value: JsonValue): Uint8Array;
/** A deep copy of a value, sharing no Maps or arrays with the original. */
export declare function cloneJsonValue(root: JsonValue): JsonValue;
