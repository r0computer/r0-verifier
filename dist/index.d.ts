// Modified by r0, 2026
import { type Reference } from "./internal/endorsement/reference.js";
import { type ExpectedSevSnp, type ExpectedTdx, type Register } from "./measurement.js";
export { Verifier, type ArtifactTrust, type ConfigAuthorizer, type ConfigSigningKeys, type ConfigTrust, type EmbeddedArtifacts, type EmbeddedConfig, type EmbeddedConfigReference, type EndorsedArtifacts, type Pin, type Policy, type Registries, } from "./verifier.js";
export { cryptoMaterialData, VerifiedFacts, type ArtifactVerification, type ArtifactVerificationJSON, type ConfigVerification, type ConfigVerificationJSON, type MeasurementJSON, type ReferenceSource, type VerificationMetadata, type VerificationMetadataJSON, type VerifiedFactsJSON, } from "./verification.js";
export { hpkePublicKeyFP, REPORT_SCHEMA_VERSION, VerificationReport, type CPUEvidence, type ExpectedFacts, type ExpectedFactsJSON, type MeasuredFacts, type MeasuredFactsJSON, type PartialFacts, type PartialFactsJSON, type Step, type StepJSON, type StepStatus, type VerificationReportJSON, } from "./report.js";
export type { ConfigEndorsement } from "./document/collateral/config.js";
export type { RuntimeReference } from "./document/collateral/runtime.js";
export { UsageError, VerificationError, VerifyError, type Layer } from "./errors.js";
export { ATTESTATION_V3_FORMAT, CRYPTO_MATERIAL_ID_HPKE, CRYPTO_MATERIAL_ID_HPKE_PQ, CRYPTO_MATERIAL_ID_TLS, CRYPTO_MATERIAL_V1_FORMAT, DEVICE_EVIDENCE_V1_FORMAT, KEY_MLKEM768_X25519_HPKE_V1_FORMAT, KEY_SPKI_FP_SHA256_V1_FORMAT, KEY_SPKI_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT, NONCE_SIZE, NVIDIA_GPU_EVIDENCE_V1_FORMAT, randomNonce, REPORT_DATA_V1_ALGORITHM, SEV_SNP_REPORT_V1_FORMAT, TDX_QUOTE_V1_FORMAT, type CryptoMaterialItem, } from "./document/document.js";
export { formatMeasurement, REGISTER_SIZE, registerHex, type Expected, type ExpectedSevSnp, type ExpectedTdx, type Measurement, type Register, type SevSnpMeasurement, type TdxMeasurement, } from "./measurement.js";
export type { Reference };
export { fromHex, toHex } from "./internal/bytes.js";
/**
 * The public registry's ID, the one accepted by default. A `registries`
 * config trust names the exact accepted set, so one that accepts the public
 * registry alongside others lists it: `[PUBLIC_REGISTRY_ID, ...mine]`.
 */
export declare const PUBLIC_REGISTRY_ID: string;
/** Validates `owner/name[@tag][@sha256:digest]` and returns its parts, "" for an absent part. Throws UsageError. */
export declare function parseReference(ref: string): Reference;
/** Decodes a register from hex in either case. Throws UsageError for bad hex or length. */
export declare function parseRegister(s: string): Register;
/** Parses an SEV-SNP expectation; "" leaves the launch register unconstrained. Throws UsageError for a bad register. */
export declare function parseExpectedSevSnp(launch: string): ExpectedSevSnp;
/** Parses a TDX expectation; "" leaves that register unconstrained. Throws UsageError for a bad register. */
export declare function parseExpectedTdx(mrtd: string, rtmr0: string, rtmr1: string, rtmr2: string, rtmr3: string): ExpectedTdx;
/**
 * The SHA-256 of a DER certificate's SubjectPublicKeyInfo, lowercase hex: the
 * form the endorsed TLS key takes, for pinning a connection to it. Throws
 * UsageError for bytes that are not a certificate.
 */
export declare function certPubkeyFP(certDer: Uint8Array): Promise<string>;
