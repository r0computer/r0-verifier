// Modified by r0, 2026
/** AMD SEV-SNP report authentication (VCEK chain to the pinned product roots, CRL, report signature). */
export interface SevEvidence {
    readonly report: Uint8Array;
    readonly vcekDer: Uint8Array;
    readonly certChainPem: string;
    readonly crlDer: Uint8Array;
}
export interface SevAuthenticated {
    readonly expiresAt: Date;
    readonly identity: unknown;
    readonly measurement: { readonly platform: "sev-snp"; readonly launch: Uint8Array };
}
export declare function authenticateSev(evidence: SevEvidence, now: Date, opts?: { dangerousTestOnlyRoot?: Uint8Array }): Promise<SevAuthenticated>;
export declare const PRODUCT_GENOA: "Genoa";
export declare const PRODUCT_TURIN: "Turin";
export declare const REPORT_SIZE: number;
