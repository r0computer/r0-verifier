// Modified by r0, 2026
/**
 * The key under which every error of this package carries its brand: its
 * class name, stamped by the constructor. The key is registered globally, so
 * two copies of the package loaded side by side (two versions installed, or
 * a bundle that failed to dedupe) share it, and `instanceof` against one
 * copy's classes recognizes the other copy's errors.
 */
const BRAND = Symbol.for("@tinfoilsh/verifier.error");
/** The brand `value` carries, or undefined for anything this package didn't construct. */
function brandOf(value) {
    if (typeof value !== "object" || value === null)
        return undefined;
    const brand = value[BRAND];
    return brand === "UsageError" || brand === "VerificationError" ? brand : undefined;
}
/** Stamps `err` with its brand, as a non-enumerable property so serializing or logging the error doesn't show it. */
function stamp(err, brand) {
    Object.defineProperty(err, BRAND, { value: brand, enumerable: false, writable: false, configurable: false });
}
/** Whether `value` is an instance of `cls` by its prototype chain: the usual `instanceof`, which a subclass defined outside this package relies on. */
const byPrototype = (cls, value) => Function.prototype[Symbol.hasInstance].call(cls, value);
/**
 * Base class for every error this package throws. `instanceof` holds for
 * an error from another loaded copy of the package too: each error carries
 * a brand under a globally registered key, which the three classes of this
 * module check after the prototype chain. `Symbol.hasInstance` is
 * inherited, so each check applies only when `this` is that class itself;
 * a subclass defined elsewhere matches by its prototype chain alone.
 */
export class VerifyError extends Error {
    constructor(message, options) {
        super(message);
        if (options?.cause !== undefined) {
            this.cause = options.cause;
        }
    }
    static [Symbol.hasInstance](value) {
        return byPrototype(this, value) || (this === VerifyError && brandOf(value) !== undefined);
    }
}
/** The verifier was built or called with invalid inputs. Retrying won't help. */
export class UsageError extends VerifyError {
    constructor(message, options) {
        super(`usage error: ${message}`, options);
        this.name = "UsageError";
        stamp(this, "UsageError");
    }
    static [Symbol.hasInstance](value) {
        return byPrototype(this, value) || (this === UsageError && brandOf(value) === "UsageError");
    }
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
export class VerificationError extends VerifyError {
    constructor(message, options) {
        super(`verification error: ${options.layer}: ${message}`, options);
        this.name = "VerificationError";
        this.layer = options.layer;
        this.report = options.report;
        stamp(this, "VerificationError");
    }
    static [Symbol.hasInstance](value) {
        // A copy of the package from before reports carries the brand without a report, which this class promises.
        return byPrototype(this, value) || (this === VerificationError && brandOf(value) === "VerificationError" && typeof value.report === "object");
    }
}
