// Typed lint gate (spec 03): strictTypeChecked on src/**/*.mts only;
// generated .mjs siblings and hand-written JS get the untyped recommended set.
// Assertion-class rules follow the boundary-adapter pattern (see
// docs/development/TYPE-SAFETY.md exception ledger): validated boundary
// conversions only, never assertions on trusted-domain values. All
// classes are errors as of 2026-12-14 (measured 0/0); the
// check:no-new-violations ratchet guards the all-zero baseline.
import js from '@eslint/js';
import tseslint from 'typescript-eslint';

const typedPreset = tseslint.configs.strictTypeChecked.map((config) => ({
  ...config,
  files: ['src/**/*.mts'],
}));

export default tseslint.config(
  // test/fixtures/fitness/: intentional architecture violations, staged
  // into a temp mirror tree by test/architecture-fitness.test.mjs.
  { ignores: ['node_modules/**', 'out/**', 'test/fixtures/fitness/**'] },
  ...typedPreset,
  {
    files: ['src/**/*.mts'],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    linterOptions: { reportUnusedDisableDirectives: 'error' },
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-unsafe-assignment': 'error',
      '@typescript-eslint/no-unsafe-argument': 'error',
      '@typescript-eslint/no-unsafe-member-access': 'error',
      '@typescript-eslint/no-unsafe-call': 'error',
      '@typescript-eslint/no-unsafe-return': 'error',
      '@typescript-eslint/no-non-null-assertion': 'error',
      '@typescript-eslint/no-floating-promises': ['error', { ignoreVoid: false }],
      '@typescript-eslint/no-misused-promises': 'error',
      '@typescript-eslint/switch-exhaustiveness-check': 'error',
      '@typescript-eslint/only-throw-error': 'error',
      '@typescript-eslint/ban-ts-comment': ['error', { 'ts-expect-error': true, 'ts-ignore': true, 'ts-nocheck': true }],
      // Tracked classes (ledger EX-T1..T4): promoted warn→error on
      // 2026-12-14 after the fix waves brought src/**/*.mts to a measured
      // 0 errors / 0 warnings (remeasure in /tmp/eslint-scope-20261214.json).
      // Any recurrence now fails `npm run lint` directly.
      '@typescript-eslint/consistent-type-assertions': ['error', { assertionStyle: 'never' }],
      '@typescript-eslint/no-unsafe-type-assertion': 'error',
      '@typescript-eslint/restrict-template-expressions': 'error',
      '@typescript-eslint/strict-boolean-expressions': 'error',
      '@typescript-eslint/no-unnecessary-condition': 'error',
    },
  },
  {
    // Intentional negative type tests only (spec 08): @ts-expect-error with a
    // reason is the mechanism; never extend this override to src/.
    files: ['type-tests/**/*.mts'],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    plugins: {
      '@typescript-eslint': tseslint.plugin,
    },
    rules: {
      '@typescript-eslint/ban-ts-comment': ['error', { 'ts-expect-error': 'allow-with-description', 'ts-ignore': true, 'ts-nocheck': true }],
    },
  },
  {
    ...js.configs.recommended,
    files: ['bin/**/*.mjs', 'tools/**/*.mjs', 'test/**/*.mjs', 'deploy/**/*.mjs', 'eslint.config.mjs', '.dependency-cruiser.mjs'],
    languageOptions: {
      // Node.js runtime globals used by bin/tools/test scripts. Declaring
      // the environment keeps no-undef at error strength; it is not a
      // suppression. Names measured from actual usage (bin/tools remeasure
      // 2026-12-14; the 8 test-only names added after independent review
      // 246 verified each is a genuine Node 22 global); add a name only
      // when a script uses that global.
      globals: {
        AbortController: 'readonly',
        AbortSignal: 'readonly',
        Buffer: 'readonly',
        DOMException: 'readonly',
        Response: 'readonly',
        TextDecoder: 'readonly',
        TextEncoder: 'readonly',
        URL: 'readonly',
        URLSearchParams: 'readonly',
        clearInterval: 'readonly',
        clearTimeout: 'readonly',
        console: 'readonly',
        fetch: 'readonly',
        performance: 'readonly',
        process: 'readonly',
        queueMicrotask: 'readonly',
        setImmediate: 'readonly',
        setInterval: 'readonly',
        setTimeout: 'readonly',
        structuredClone: 'readonly',
      },
    },
  },
  {
    files: ['test/**/*.mjs'],
    rules: { 'no-unused-vars': 'off' },
  },
);
