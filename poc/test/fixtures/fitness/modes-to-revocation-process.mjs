// Fitness fixture (EX-A1 positive control): staged as src/modes.mjs by
// test/architecture-fitness.test.mjs. The error rules must NOT fire; only
// the warn tracker src-never-to-bin reports this single allowed edge.
import { __fitness_stub__ as probe } from '../bin/revocation-process.mjs';

export const fitnessProbe = probe;
