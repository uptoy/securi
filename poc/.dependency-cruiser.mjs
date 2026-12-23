// Dependency architecture gate (spec 07), run on compiled .mjs so
// string-literal dynamic imports resolve. Reachability (transitive
// web-closure exclusion) stays with the S7 closure tests and
// stage-engine; these rules are direct-edge backstops.
// Identifier-bound dynamic imports are not resolved here (modes ->
// bin/revocation-process EX-A1, bin/portfolio -> src/modes); the
// check:imports gate and S7 closure tests pin those instead.
// The single known violation modes -> bin/revocation-process is
// ledgered as EX-A1 in docs/development/TYPE-SAFETY.md (warn until
// the revocation entry moves or modes spawns it by path instead).
// The *-except-ex-a1 error rules encode that single edge as the only
// allowed src -> bin edge; the warn rule above stays as its tracker.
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
            name: 'src-never-to-bin-except-ex-a1',
            severity: 'error',
            comment: 'No src module except modes may import bin/ (EX-A1 pair below).',
            from: { path: '^src/(?!modes\\.mjs$)' },
            to: { path: '^bin/' },
        },
        {
            name: 'modes-never-to-other-bin',
            severity: 'error',
            comment: 'modes may import only bin/revocation-process.mjs (EX-A1).',
            from: { path: '^src/modes\\.mjs$' },
            to: { path: '^bin/(?!revocation-process\\.mjs$)' },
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
        {
            name: 'src-never-to-type-tests',
            severity: 'error',
            comment: 'src/ must not import type-tests/ (test/ is covered by src-never-to-tools-or-test).',
            from: { path: '^src/' },
            to: { path: '^type-tests/' },
        },
        {
            name: 'normalize-never-to-wiring',
            severity: 'error',
            comment: 'normalize leaves (and facade) never import bin/ entrypoints or web-audit-routes wiring.',
            from: { path: '^src/normalize(/|\\.mjs$)' },
            to: { path: '^bin/|^src/web-audit-routes\\.mjs$' },
        },
        {
            name: 'web-ui-never-to-wiring',
            severity: 'error',
            comment: 'web-ui is presentation only: no bin/ or consent-store/consent-watch impl; consentEnabled flag is the seam.',
            from: { path: '^src/web-ui\\.mjs$' },
            to: { path: '^bin/|^src/web-(audit-routes|consent-store|consent-watch|consent)\\.mjs$' },
        },
        {
            name: 'bin-never-to-normalize-internals',
            severity: 'error',
            comment: 'bin/ uses the src/normalize.mjs facade, never src/normalize/* per-tool modules directly.',
            from: { path: '^bin/' },
            to: { path: '^src/normalize/' },
        },
    ],
    options: {
        // doNotFollow (not exclude) for test/tools/deploy/out: the edge from
        // src/bin into those trees stays in the graph so src-never-to-tools-
        // or-test can fire, but their own dependencies are never followed.
        // With exclude, depcruise dropped those edges before rule matching
        // and that rule could never fire (measured 2026-12-14).
        doNotFollow: { path: 'node_modules|^(test|tools|deploy|out)/' },
        tsConfig: { fileName: 'tsconfig.json' },
    },
};
