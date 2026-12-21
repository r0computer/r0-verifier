// Modified by r0, 2026
/** Release references and the identity of an authenticated artifact. */
/** A GitHub "owner/name" repository slug. */
export declare const REPO_NAME_RE: RegExp;
/** A lowercase 40-hex Git commit. */
export declare const GIT_COMMIT_RE: RegExp;
/** A lowercase 64-hex SHA-256. */
export declare const SHA256_DIGEST_RE: RegExp;
/** A pinned `owner/name[@tag][@sha256:digest]` reference. */
export interface Reference {
    readonly repo: string;
    readonly tag: string;
    readonly digest: string;
}
/** Validates `owner/name[@tag][@sha256:digest]` and returns its parts; absent parts are "". */
export declare function parseReference(ref: string): Reference;
/** The release an authenticated bundle came from, as proven by its signing certificate and statement. */
export interface AuthenticatedArtifact {
    readonly repo: string;
    readonly tag: string;
    /** Lowercase 40-hex Git commit. */
    readonly commit: string;
    readonly subjectName: string;
    /** Lowercase hex. */
    readonly digest: string;
}
/** Every field well-formed: a repository slug, a non-empty tag, a Git commit, a subject name, a SHA-256. */
export declare function validateAuthenticatedArtifact(a: AuthenticatedArtifact): void;
/** The repository whose runtime and platform releases are pinned by numeric id. */
export declare const RUNTIME_REPO_ID = "902195777";
export declare const TINFOIL_ORGANIZATION_ID = "168487856";
export declare const FRESHNESS_WITNESS_REPO = "tinfoilsh/freshness-witness";
