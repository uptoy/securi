// Fitness fixture: staged as src/__fitness_probe__.mjs by
// test/architecture-fitness.test.mjs. Expected rule: src-never-to-tools-or-test.
import { __fitness_stub__ as probe } from '../tools/__fitness_stub__.mjs';

export const fitnessProbe = probe;
