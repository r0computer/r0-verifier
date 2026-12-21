// Modified by r0, 2026
import type { Reference } from "../../internal/endorsement/reference.js";
import type { JsonValue } from "../../internal/json/index.js";
import { type Entry } from "./collateral.js";
export declare const RUNTIME_REPO = "tinfoilsh/cvmimage";
export declare const RUNTIME_ID = "runtime";
export declare const RUNTIME_V1_FORMAT = "https://tinfoil.sh/collateral/igvm-runtime/v1";
export declare const PLATFORM_ID = "platform";
/** A runtime release pin: a runtime release is named the same way as a code release. */
export type RuntimeReference = Reference;
/** Repo must be cvmimage, tag a full semver, digest 32-byte lowercase hex. */
export declare function validateRuntimeReference(r: RuntimeReference): void;
/** Field-by-field equality of two runtime references; used by the provenance layer's runtime authentication. */
export declare function runtimeReferenceEqual(a: RuntimeReference, b: RuntimeReference): boolean;
/** Decoded runtime collateral. */
export interface RuntimeCollateral extends RuntimeReference {
    readonly manifest: Uint8Array;
    readonly bundle: JsonValue;
}
export declare function decodeRuntime(entry: Entry): RuntimeCollateral;
