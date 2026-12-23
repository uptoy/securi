// Static guards for the root-owned deployer entry point (S03).
// The deployer is the only sudo-permitted path; these assertions keep it
// fixed-argument, root-only, and free of SETENV / ubuntu-staged secrets.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root: string = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const deployer: string = readFileSync(resolve(root, 'deploy/sakura/deploy-public-replay.sh'), 'utf8');
const sudoers: string = readFileSync(resolve(root, 'deploy/sakura/securi-deploy.sudoers'), 'utf8');
const installer: string = readFileSync(resolve(root, 'deploy/sakura/install-public-replay.sh'), 'utf8');

test('deployer requires root and restricts release dirs to the releases root', () => {
  assert.match(deployer, /\[ "\$\(id -u\)" -ne 0 \]/);
  assert.match(deployer, /releases_root=\/home\/ubuntu\/\.local\/share\/securi\/releases/);
  assert.match(deployer, /canonicalizes outside the releases root; refusing/);
  assert.match(deployer, /sha256sum -c image\.tar\.sha256/);
});

test('deployer takes exactly one release argument (fixed form)', () => {
  assert.match(deployer, /\[ "\$#" -eq 1 \] \|\| \{ echo 'usage: deploy-public-replay \[--dry-run\] <release-dir> \| --rollback'/);
});

test('deployer loads only allowlisted keys from /etc/securi/egress.env', () => {
  assert.match(deployer, /SECURI_OWN_HOST\|SECURI_CONSENT_DIR\|SECURI_DB_DIR\|PORTFOLIO_AUDIT_CRAWL_MAX_PAGES/);
  assert.match(deployer, /_file=\/etc\/securi\/egress\.env/);
});

test('sudoers template permits only the fixed deployer forms, without SETENV', () => {
  const rules: string = sudoers.split('\n').filter((l: string): boolean => l.startsWith('ubuntu')).join('\n');
  assert.doesNotMatch(rules, /SETENV/);
  assert.doesNotMatch(sudoers, /NOPASSWD:\s*ALL/);
  assert.match(sudoers, /deploy-public-replay \/home\/ubuntu\/\.local\/share\/securi\/releases\/\*/);
  assert.match(sudoers, /deploy-public-replay --dry-run \/home\/ubuntu\/\.local\/share\/securi\/releases\/\*/);
  assert.match(sudoers, /deploy-public-replay --rollback\n$/);
});

test('deployer never copies works-auth.env from ubuntu-writable staging', () => {
  assert.doesNotMatch(deployer, /public-candidate/);
  assert.match(deployer, /staged works-auth\.env must already exist root-owned|staged works-auth\.env missing/);
  assert.match(deployer, /stat -c '%u' "\$staging\/works-auth\.env"/);
});

test('installer staging base can be overridden by the root-owned deployer', () => {
  assert.match(installer, /base=\$\{SECURI_PUBLIC_BASE:-\/home\/ubuntu\/\.local\/share\/securi\/public-candidate\}/);
  assert.match(deployer, /export SECURI_PUBLIC_BASE=\$staging/);
  assert.match(deployer, /SECURI_DB_DIR\|PORTFOLIO_AUDIT_CRAWL_MAX_PAGES/);
});
