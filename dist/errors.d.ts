// Modified by r0, 2026
import type { VerificationReport } from "./report.js";
/** The verification layers today, in the order a document passes through them. */
export type KnownLayer = 
/** The document can't be parsed, isn't bound to the nonce, or contradicts itself. */
"envelope"
/** Reference values failed to authenticate or don't match the requested workload. */
 | "provenance"
/** Hardware evidence isn't authentic. */
 | "quote"
/** Authentic evidence doesn't satisfy the policy. */
 | "policy";
/**
 * Names the verification layer that rejected a document: one of the
 * {@link KnownLayer} values today, and a later version may add more. The
 * type is open so a caller compiles against the names it knows; a value it
 * doesn't recognize is still a rejection, at a stage it has no name for,
 * and must be treated as one.
 */
export type Layer = KnownLayer | (string & {});
/**
 * Base class for every error this package throws. `instanceof` holds for
 * an error from another loaded copy of the package too: each error carries
 * a brand under a globally registered key, which the three classes of this
 * module check after the prototype chain. `Symbol.hasInstance` is
 * inherited, so each check applies only when `this` is that class itself;
 * a subclass defined elsewhere matches by its prototype chain alone.
 */
export declare abstract class VerifyError extends Error {
    readonly cause?: unknown;
    constructor(message: string, options?: {
        cause?: unknown;
    });
    static [Symbol.hasInstance](value: unknown): boolean;
}
/** The verifier was built or called with invalid inputs. Retrying won't help. */
export declare class UsageError extends VerifyError {
    constructor(message: string, options?: {
        cause?: unknown;
    });
    static [Symbol.hasInstance](value: unknown): boolean;
}
/**
 * A document that must not be trusted, the layer that rejected it, and the
 * report of the rejected verification. The verifier fails closed: a failure
 * inside a layer that is not itself a VerifyError, such as a bug or an
 * exhausted resource, is reported as a rejection at that layer with the
 * underlying error as `cause`. An unfamiliar message at a layer may
 * therefore be the verifier failing rather than the document, and `cause`
 * says which. The message reads `verification error: <layer>: <message>`;
 * the layer, the report and the cause are given in the options.
 */
export declare class VerificationError extends VerifyError {
    readonly layer: Layer;
    /**
     * The report of the rejected verification: the step that failed, whose
     * layer is this error's, and the partial facts that the steps before it
     * established. It never holds verified facts.
     */
    readonly report: VerificationReport;
    constructor(message: string, options: {
        layer: Layer;
        report: VerificationReport;
        cause?: unknown;
    });
    static [Symbol.hasInstance](value: unknown): boolean;
}
