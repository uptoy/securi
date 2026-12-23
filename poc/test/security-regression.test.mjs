import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isLoopback } from '../src/exec.mjs';
// Security regression tests (DevSecOps v1.0, 2026-12-22).
// isLoopback classifies tool egress remotes in audit reports: a false
// "loopback" hides real external egress, and a false "external" floods
// reports. Both directions must stay accurate, including lookalike hosts.
const LOOPBACK = [
    '127.0.0.1',
    '127.0.0.1:8080',
    '127.1.2.3:443',
    '[::1]',
    '[::1]:3000',
    '[::ffff:127.0.0.1]:9000',
    'localhost',
    'localhost:5173',
];
const NOT_LOOPBACK = [
    '10.0.0.5',
    '192.168.1.10:80',
    '172.16.0.3',
    '8.8.8.8:53',
    'example.com:443',
    '[::1].evil.example',
    'localhost.evil.example',
    'evil-localhost.example',
    '127.0.0.1.evil.example',
    '2130706433', // decimal spelling of 127.0.0.1 must not classify as loopback by string prefix
    '0x7f000001',
    '',
];
test('isLoopback accepts canonical loopback remotes', () => {
    for (const remote of LOOPBACK) {
        assert.equal(isLoopback(remote), true, `expected loopback: ${remote}`);
    }
});
test('isLoopback rejects external, private and lookalike remotes', () => {
    for (const remote of NOT_LOOPBACK) {
        assert.equal(isLoopback(remote), false, `expected non-loopback: ${remote}`);
    }
});
