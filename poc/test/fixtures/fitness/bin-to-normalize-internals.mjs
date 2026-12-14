// Fitness fixture: staged as bin/__fitness_probe__.mjs by
// test/architecture-fitness.test.mjs. Expected rule: bin-never-to-normalize-internals.
import { __fitness_stub__ as probe } from '../src/normalize/common.mjs';

export const fitnessProbe = probe;
