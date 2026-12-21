// Modified by r0, 2026
import { toHex } from "../../bytes.js";
import { pckExtensions } from "./pck.js";
/**
 * The platform identity of a TDX machine: the 16-byte PPID from the SGX
 * extension of the PCK leaf certificate, lowercase hex. The leaf must have
 * been authenticated to the Intel root first; this only reads it.
 */
export function identity(leaf) {
    return toHex(pckExtensions(leaf).ppid);
}
