// Negative type tests (spec 08): branded domains must not interconvert.
// The expect-error directive is allowed ONLY in this directory (see eslint.config.mjs).
import { isPublicIPv4 } from '../src/nonpublic.mjs';
import { normalizeWebStatus } from '../src/web-score.mjs';
import type { ScoreGrade } from '../src/web-score.mjs';

const status: string = normalizeWebStatus('observed');
// @ts-expect-error: ScoreGrade is a closed union; arbitrary string is rejected
const badGrade: ScoreGrade = status;
const goodGrade: ScoreGrade = 'S';
void goodGrade;
void badGrade;
void isPublicIPv4;
