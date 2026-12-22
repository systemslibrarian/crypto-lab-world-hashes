/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/sm3-collision.ts';
export const testFile = 'src/challenge/sm3-collision.test.ts';

const contract = 'pins the width, the budget, the limits and what info() discloses';
const openssl = 'gives the first 24 bits of the published and the OpenSSL digests';
const firstMatch = 'finds the first match where OpenSSL found it';
const birthday = 'is won by a birthday search in fresh games';
const fresh = 'draws a new random label for every game';
const conditions = 'needs the label, two different inputs, counted hashes and a match, each on its own';
const bothLabelled = 'needs the label on both inputs, not only on one';
const allBits = 'needs all 24 bits to agree: 23 are not enough';
const explained = 'explains the first condition that failed, and the work, in plain words';
const counted = 'counts every input, and hashing one input twice is no match';
const errors = 'stops the game on a wrong answer, a wrong list, extra calls or too many hashes';
const record = 'keeps a record of both inputs, every check and the work';

export const mutations = [
  // The win conditions, each removed or loosened on its own.
  { name: 'only input A needs the label', owner: bothLabelled,
    before: 'const bothLabelled = a.startsWithLabel && b.startsWithLabel;',
    after: 'const bothLabelled = a.startsWithLabel;' },
  { name: 'only input B needs the label', owner: bothLabelled,
    before: 'const bothLabelled = a.startsWithLabel && b.startsWithLabel;',
    after: 'const bothLabelled = b.startsWithLabel;' },
  { name: 'the label may be anywhere in the input', owner: bothLabelled,
    before: 'startsWithLabel: hex.startsWith(bytesToHex(label)),',
    after: 'startsWithLabel: hex.includes(bytesToHex(label)),' },
  { name: 'the same input twice counts as two', owner: conditions,
    before: 'const different = a.hex !== b.hex;',
    after: 'const different = true;' },
  { name: 'one hashed input is enough', owner: conditions,
    before: 'const bothHashed = a.wasHashed && b.wasHashed;',
    after: 'const bothHashed = a.wasHashed || b.wasHashed;' },
  { name: 'only input A must be hashed', owner: conditions,
    before: 'const bothHashed = a.wasHashed && b.wasHashed;',
    after: 'const bothHashed = a.wasHashed;' },
  { name: 'inputs need not be hashed', owner: conditions,
    before: 'wasHashed: known.has(hex),',
    after: 'wasHashed: true,' },
  { name: 'any two truncated digests match', owner: conditions,
    before: 'const match = a.truncated === b.truncated;',
    after: 'const match = true;' },
  { name: '20 bits are enough for a match', owner: allBits,
    before: 'const match = a.truncated === b.truncated;',
    after: 'const match = a.truncated.slice(0, 5) === b.truncated.slice(0, 5);' },
  { name: 'the label is dropped from the win', owner: conditions,
    before: 'won: bothLabelled && different && bothHashed && match,',
    after: 'won: different && bothHashed && match,' },
  { name: 'different inputs are dropped from the win', owner: conditions,
    before: 'won: bothLabelled && different && bothHashed && match,',
    after: 'won: bothLabelled && bothHashed && match,' },
  { name: 'counted hashes are dropped from the win', owner: conditions,
    before: 'won: bothLabelled && different && bothHashed && match,',
    after: 'won: bothLabelled && different && match,' },
  { name: 'the match is dropped from the win', owner: conditions,
    before: 'won: bothLabelled && different && bothHashed && match,',
    after: 'won: bothLabelled && different && bothHashed,' },

  // The hash itself: the lab's SM3, cut to the first 24 bits.
  { name: 'another hash function', owner: openssl,
    before: "const bits = truncateDigest(computeHex('sm3', input), TRUNCATED_BITS);",
    after: "const bits = truncateDigest(computeHex('sha256', input), TRUNCATED_BITS);" },
  { name: 'the oracle drops the last of the 24 bits', owner: openssl,
    before: "const bits = truncateDigest(computeHex('sm3', input), TRUNCATED_BITS);",
    after: "const bits = truncateDigest(computeHex('sm3', input), TRUNCATED_BITS) & ~1;" },
  { name: 'the last bits instead of the first', owner: openssl,
    before: 'return Uint8Array.of(bits >>> 16, (bits >>> 8) & 0xff, bits & 0xff);',
    after: 'return Uint8Array.of(bits & 0xff, (bits >>> 8) & 0xff, bits >>> 16);' },
  { name: 'a different truncation width than the page says', owner: contract,
    before: 'export const TRUNCATED_BITS = 24;',
    after: 'export const TRUNCATED_BITS = 23;' },

  // Fresh randomness and what info() discloses.
  { name: 'every game has the same label', owner: fresh,
    before: 'globalThis.crypto.getRandomValues(new Uint8Array(LABEL_BYTES))',
    after: 'new Uint8Array(LABEL_BYTES).fill(7)' },
  { name: 'a shorter label', owner: contract,
    before: 'export const LABEL_BYTES = 8;',
    after: 'export const LABEL_BYTES = 4;' },
  { name: 'info() shows a label that is not the one judged', owner: contract,
    before: 'return { label, budget: HASH_BUDGET };',
    after: 'return { label: new Uint8Array(LABEL_BYTES), budget: HASH_BUDGET };' },
  { name: 'info() hides the budget', owner: contract,
    before: 'return { label, budget: HASH_BUDGET };',
    after: 'return { label };' },

  // The limits.
  { name: 'a larger budget', owner: contract,
    before: 'export const HASH_BUDGET = 20_000;',
    after: 'export const HASH_BUDGET = 20_480;' },
  { name: 'the budget counts calls, not inputs', owner: errors,
    before: 'cost: (argument: unknown): number => readInputs(argument).length,',
    after: 'cost: (argument: unknown): number => Math.min(1, readInputs(argument).length),' },
  { name: 'longer lists in one call', owner: errors,
    before: 'if (raw.length > MAX_INPUTS_PER_CALL) {',
    after: 'if (raw.length > 2 * MAX_INPUTS_PER_CALL) {' },
  { name: 'longer inputs', owner: errors,
    before: 'if (value.length > MAX_INPUT_BYTES) {',
    after: 'if (value.length > MAX_INPUT_BYTES + 1) {' },
  { name: 'the call limit is not enforced', owner: errors,
    before: 'if (hashCalls > MAX_HASH_CALLS) {',
    after: 'if (hashCalls > MAX_HASH_CALLS + 1) {' },
  { name: 'more free info() calls than the page says', owner: errors,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },

  // Parsing: wrong answers and wrong lists must be errors, never losses or wins.
  { name: 'an empty list is accepted', owner: errors,
    before: "if (raw.length === 0) throw new Error('oracle.hash needs at least one input in its list.');",
    after: '' },
  { name: 'one input is taken as a list', owner: errors,
    before: 'if (!Array.isArray(raw)) {',
    after: 'if (raw instanceof Uint8Array) return [raw];\n  if (!Array.isArray(raw)) {' },
  { name: 'a longer answer is cut to two inputs', owner: errors,
    before: 'if (!Array.isArray(raw) || raw.length !== 2) {',
    after: 'if (!Array.isArray(raw) || raw.length < 2) {' },
  { name: 'input A is read twice and input B is never read', owner: errors,
    before: "return { a: readInput(raw[0], 'Input A'), b: readInput(raw[1], 'Input B') };",
    after: "return { a: readInput(raw[0], 'Input A'), b: readInput(raw[0], 'Input B') };" },
  { name: 'text is quietly turned into bytes', owner: errors,
    before: 'function readInput(value: unknown, name: string): Uint8Array {\n',
    after: "function readInput(value: unknown, name: string): Uint8Array {\n  if (typeof value === 'string') return new TextEncoder().encode(value);\n" },
  { name: 'info() accepts an argument', owner: errors,
    before: 'if (!empty) throw',
    after: 'if (false && !empty) throw' },

  // The count of the work and the record.
  { name: 'hashes from oracle.hash are not recorded', owner: birthday,
    before: "return log.filter((entry) => entry.method === 'hash').flatMap((entry) => {",
    after: "return log.filter((entry) => entry.method === 'info').flatMap((entry) => {" },
  { name: 'one input hashed twice counts as a match', owner: counted,
    before: 'else if (earlier.input !== input) {',
    after: 'else {' },
  { name: 'the first match is reported one hash late', owner: firstMatch,
    before: 'return { hashes: hashed.length, firstMatch: { earlier: earlier.number, later: index + 1 } };',
    after: 'return { hashes: hashed.length, firstMatch: { earlier: earlier.number, later: index + 2 } };' },
  { name: 'the full digests are said to differ when they do not', owner: explained,
    before: "const full = result.fullDigestsDiffer ? ' The two full digests are still different.' : '';",
    after: "const full = ' The two full digests are still different.';" },
  { name: 'the message names the wrong input', owner: explained,
    before: "return a ? 'Input A does' : 'Input B does';",
    after: "return a ? 'Input B does' : 'Input A does';" },
  { name: 'the record hides the birthday expectation', owner: record,
    before: 'birthday_expectation: BIRTHDAY_EXPECTATION,',
    after: 'birthday_expectation: 4096,' },
  { name: 'a loss hides the match that was there', owner: explained,
    before: 'const work = explainWork(tally, result.match);',
    after: 'const work = explainWork({ ...tally, firstMatch: null }, result.match);' },
];
