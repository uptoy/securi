// Dependency architecture gate (spec 07), run on compiled .mjs so
// const-literal dynamic imports resolve. Reachability (transitive
// web-closure exclusion) stays with the S7 closure tests and
// stage-engine; these rules are direct-edge backstops.
// The single known violation modes -> bin/revocation-process is
// ledgered as EX-A1 in docs/development/TYPE-SAFETY.md (warn until
// the revocation entry moves or modes spawns it by path instead).
export default {
  forbidden: [
    {
      name: 'no-circular',
      severity: 'error',
      comment: 'Module dependency cycles are forbidden.',
      from: {},
      to: { circular: true },
    },
    {
      name: 'src-never-to-bin',
      severity: 'warn',
      comment: 'src/ must not import bin/ entrypoints (EX-A1: modes -> revocation-process).',
      from: { path: '^src/' },
      to: { path: '^bin/' },
    },
    {
      name: 'src-never-to-tools-or-test',
      severity: 'error',
      from: { path: '^src/' },
      to: { path: '^(tools|test|deploy)/' },
    },
    {
      name: 'web-never-to-active',
      severity: 'error',
      comment: 'Client-served web modules never import CLI-active modules directly.',
      from: { path: '^src/web-' },
      to: { path: '^src/(modes|exec|probe|target-lock)\\.mjs$' },
    },
    {
      name: 'web-never-to-child-process',
      severity: 'error',
      from: { path: '^src/web-' },
      to: { dependencyTypes: ['core'], path: '^node:child_process$' },
    },
    {
      name: 'child-process-only-in-active-src',
      severity: 'error',
      comment: 'node:child_process only in exec/modes (dynamic loaders).',
      from: { path: '^src/(?!exec\\.mjs$|modes\\.mjs$)' },
      to: { dependencyTypes: ['core'], path: '^node:child_process$' },
    },
    {
      name: 'no-browser-automation-in-src-bin',
      severity: 'error',
      from: { path: '^(src|bin)/' },
      to: { path: '(playwright|puppeteer)' },
    },
    {
      name: 'web-entrypoints-no-child-process',
      severity: 'error',
      from: { path: '^bin/(portfolio|diagnose-shared|stage-engine)\\.mjs$' },
      to: { dependencyTypes: ['core'], path: '^node:child_process$' },
    },
    {
      name: 'web-types-is-leaf',
      severity: 'error',
      comment: 'web-types may only be imported from; its own imports are type-only.',
      from: { path: '^src/web-types\\.mjs$' },
      to: { path: '^(src|bin)/', dependencyTypesNot: ['type-only'] },
    },
    {
      name: 'evaluate-is-leaf',
      severity: 'error',
      from: { path: '^src/evaluate\\.mjs$' },
      to: { path: '^(src|bin)/' },
    },
    {
      name: 'normalize-not-to-web-checks',
      severity: 'error',
      from: { path: '^src/normalize/' },
      to: { path: '^src/web-(tls|audit|passive|signals)\\.mjs$' },
    },
  ],
  options: {
    doNotFollow: { path: 'node_modules' },
    exclude: { path: '^(test|tools|deploy|out)/' },
    tsConfig: { fileName: 'tsconfig.json' },
  },
};
