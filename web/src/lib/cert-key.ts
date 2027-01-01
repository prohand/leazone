/**
 * NIST deprecated the curves under 384 bits at the end of 2026. key is the type
 * given by the server: "ECDSA P-256", "Ed25519", "RSA 2048"…
 */
export const isOldCertKey = (key?: string) => key === "Ed25519" || key === "ECDSA P-256" || key === "ECDSA P-224"
