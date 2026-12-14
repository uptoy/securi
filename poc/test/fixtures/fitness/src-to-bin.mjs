// Fitness fixture: staged as src/__fitness_probe__.mjs by
// test/architecture-fitness.test.mjs. Expected rule: src-never-to-bin-except-ex-a1.
import { __fitness_stub__ as probe } from '../bin/diagnose.mjs';

export const fitnessProbe = probe;
