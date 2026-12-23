// Type-only bridges for Docker-staged import specifiers. The runtime
// specifiers resolve inside the deployed container (files copied beside
// the importer, or mounted under /app); they intentionally stay
// unchanged. These declarations only give tsc the types of the in-tree
// sources those staged copies are built from.

// poc/bin/engine-retire.mjs is copied beside retire-tools/approved-scripts.mjs.
declare module '*/engine-retire.mjs' {
  export const runRetireOffline: typeof import('../bin/engine-retire.mjs').runRetireOffline;
}

// poc/bin/trivy-config-evidence.mjs is copied beside the trivy services.
declare module '*/trivy-config-evidence.mjs' {
  export const TRIVY_IMAGE: typeof import('../bin/trivy-config-evidence.mjs').TRIVY_IMAGE;
  export const TRIVY_INPUT: typeof import('../bin/trivy-config-evidence.mjs').TRIVY_INPUT;
  export const trivyEvidence: typeof import('../bin/trivy-config-evidence.mjs').trivyEvidence;
  export type TrivyEvidence = import('../bin/trivy-config-evidence.mjs').TrivyEvidence;
}

// The sakura capture fixture runs inside the diagnostic container where
// poc/src and poc/bin are mounted at /app (specifiers start with /app/).
declare module '*app/src/web-passive.mjs' {
  export const createPinnedScriptReader: typeof import('../src/web-passive.mjs').createPinnedScriptReader;
  export const runPassiveAudit: typeof import('../src/web-passive.mjs').runPassiveAudit;
}
declare module '*app/src/web-signals.mjs' {
  export const inspectPublicHtml: typeof import('../src/web-signals.mjs').inspectPublicHtml;
}
declare module '*app/src/web-audit.mjs' {
  export const createWebAudit: typeof import('../src/web-audit.mjs').createWebAudit;
  export type OfflineRevocationEntry = import('../src/web-audit.mjs').OfflineRevocationEntry;
}
declare module '*app/bin/portfolio.mjs' {
  export const loadPortfolioAuditSettings: typeof import('../bin/portfolio.mjs').loadPortfolioAuditSettings;
}
