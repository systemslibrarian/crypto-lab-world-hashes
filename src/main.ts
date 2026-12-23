import './styles.css';

import { ALGORITHM_LABELS, computeHex, runSelfTest } from './hashes';
import type { AlgorithmId, SelfTestReport } from './hashes';
import { crossCheckBash } from './bash';
import { crossCheckLsh } from './lsh';
import {
  EXTENDABLE_ALGORITHMS,
  attemptLengthExtension,
  checkResistance,
  crossCheckImplementations,
  noDefenceEvidence,
} from './length-extension';
import type { ExtendableAlgorithm, ExtensionAttempt, ResistanceResult } from './length-extension';
import {
  MAX_TRUNCATION_BITS,
  MIN_TRUNCATION_BITS,
  collisionVerdict,
  expectedHashes,
  findTruncatedCollision,
} from './collision-search';
import type { CollisionResult } from './collision-search';
import { mountWorldHashesChallenge } from './student-challenge';

/** The Challenge panel: one element for the life of the page, put into the last tab by render(). */
const challengeRoot = document.createElement('div');
challengeRoot.id = 'challenge';
let challengeMounted = false;

type TabId = 'sm3' | 'streebog' | 'kupyna' | 'anchors' | 'break' | 'decision' | 'standards' | 'challenge';
type InputMode = 'text' | 'hex';
type DigestSize = 256 | 512;

type CopyState = {
  key: string;
  status: 'idle' | 'copied' | 'error';
};

const state: {
  activeTab: TabId;
  intro: { input: string };
  sm3: { input: string; mode: InputMode; flip: number | null };
  streebog: { input: string; mode: InputMode; size: DigestSize };
  kupyna: { input: string; mode: InputMode; size: DigestSize };
  anchors: { input: string; mode: InputMode };
  break: {
    algorithm: ExtendableAlgorithm;
    secret: string;
    message: string;
    suffix: string;
    guessedSecretLength: number;
    attempt: ExtensionAttempt | null;
    resistance: ResistanceResult[] | null;
    collisionAlgorithm: AlgorithmId;
    collisionBits: number;
    collision: CollisionResult | null;
  };
  copyState: CopyState;
} = {
  activeTab: 'sm3',
  intro: {
    input: 'hash me'
  },
  sm3: {
    input: 'Sovereign standards still need strong engineering discipline.',
    mode: 'text',
    // Index of the character the learner has chosen to flip in the avalanche
    // demo. null = flip the last character (the default, one-character edit).
    flip: null
  },
  streebog: {
    input: 'Compliance can force algorithm choice even when trust is debated.',
    mode: 'text',
    size: 256
  },
  kupyna: {
    input: 'Cryptographic independence can be a national policy objective.',
    mode: 'text',
    size: 256
  },
  anchors: {
    input: 'One message, seven standards, seven distinct digests.',
    mode: 'text'
  },
  break: {
    algorithm: 'sha256',
    secret: 'sup3rs3cr3t',
    message: 'user=guest&role=viewer',
    suffix: '&role=admin',
    guessedSecretLength: 11,
    attempt: null,
    resistance: null,
    collisionAlgorithm: 'sha256',
    collisionBits: 24,
    collision: null
  },
  copyState: {
    key: '',
    status: 'idle'
  }
};

const encoder = new TextEncoder();

// Persisting the theme must never throw: localStorage access raises a
// SecurityError in sandboxed iframes and some private-browsing modes.
function saveTheme(theme: string): void {
  try {
    localStorage.setItem('theme', theme);
  } catch {
    /* storage unavailable — theme still applies for this session */
  }
}

// Run every known-answer test vector once, at load, against the same hashing
// code the UI uses. The result is surfaced as a trust badge in the hero so a
// visitor can see the live build matches the published standards.
const selfTest: SelfTestReport = runSelfTest();

// The attack lab reimplements the SHA-256 and SM3 compression functions,
// because no library exposes a resumable state. This cross-check runs on every
// page load: if those reimplementations ever disagreed with the audited
// libraries the rest of the lab uses, the exhibit must refuse to claim a
// forgery rather than show one it cannot justify.
const crossChecks = crossCheckImplementations();
const crossChecksAgree = crossChecks.every((check) => check.agrees);

// Bash is the one algorithm whose sponge this repo implements rather than
// imports, because the bundled library's wrapper miscomputes the rate and fails
// 7 of the 11 vectors in STB 34.101.77 Annex A. So the same discipline applies:
// every published Bash vector — the bash-f permutation and all eleven hash
// vectors — is recomputed on load, and the page says so rather than asking to
// be trusted.
const bashChecks = crossCheckBash();
const bashCheckFailures = bashChecks.filter((check) => !check.agrees).length;
const bashChecksAgree = bashCheckFailures === 0;

// LSH is the other hand-rolled primitive, and the more exposed one: there is no
// LSH on npm at all, so every constant here was transcribed. Same discipline —
// its published vectors are recomputed on load and the page reports the result.
const lshChecks = crossCheckLsh();
const lshCheckFailures = lshChecks.filter((check) => !check.agrees).length;
const lshChecksAgree = lshCheckFailures === 0;

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function normalizeHex(input: string): string {
  return input.replace(/\s+/g, '').toLowerCase();
}

function parseInput(input: string, mode: InputMode): { ok: true; bytes: Uint8Array } | { ok: false; error: string } {
  if (mode === 'text') {
    return { ok: true, bytes: encoder.encode(input) };
  }

  const normalized = normalizeHex(input);
  if (normalized.length === 0) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  if (normalized.length % 2 !== 0) {
    return { ok: false, error: 'Hex input must contain an even number of characters.' };
  }
  if (!/^[0-9a-f]+$/i.test(normalized)) {
    return { ok: false, error: 'Hex input may only contain 0-9 and a-f.' };
  }

  const bytes = new Uint8Array(normalized.length / 2);
  for (let i = 0; i < normalized.length; i += 2) {
    bytes[i / 2] = Number.parseInt(normalized.slice(i, i + 2), 16);
  }
  return { ok: true, bytes };
}

function mutateInput(input: string, mode: InputMode): string {
  if (mode === 'text') {
    if (input.length === 0) {
      return 'a';
    }
    const chars = Array.from(input);
    const last = chars.length - 1;
    chars[last] = chars[last] === 'a' ? 'b' : 'a';
    return chars.join('');
  }

  const normalized = normalizeHex(input);
  if (normalized.length === 0) {
    return '00';
  }
  const replacement = (Number.parseInt(normalized[0], 16) ^ 1).toString(16);
  return `${replacement}${normalized.slice(1)}`;
}

/**
 * Flip exactly one character of `input` at `index` (default: the last character),
 * returning the mutated string. Used by the interactive avalanche demo so the
 * learner picks which single character changes and watches the digest re-scramble.
 * The replacement is deterministic and always differs from the original char.
 */
function flipCharAt(input: string, index: number | null): { mutated: string; index: number } {
  if (input.length === 0) {
    return { mutated: 'a', index: 0 };
  }
  const chars = Array.from(input);
  const i = index === null || index < 0 || index >= chars.length ? chars.length - 1 : index;
  const c = chars[i];
  // Nudge to a visibly different, still-printable character. Letters toggle
  // case-ish (a<->b, others +1); everything else flips to '#'/'~'.
  const replacement = c === 'a' ? 'b' : c === 'A' ? 'B' : c === ' ' ? '_' : c === '#' ? '~' : '#';
  chars[i] = replacement;
  return { mutated: chars.join(''), index: i };
}

/**
 * A clickable strip of the input characters. Clicking a character selects it as
 * the Unicode code point to replace; the currently-flipped one is marked. Keyboard users
 * get real <button>s. This turns the avalanche from a pre-baked readout into
 * something the learner causes themselves.
 */
function flipStrip(input: string, flipIndex: number): string {
  const chars = Array.from(input);
  const cells = chars
    .map((c, i) => {
      // A space cell draws its U+2423 marker from CSS rather than holding it as
      // text. axe 4.14 compares a control's accessible name against everything
      // a SIGHTED user sees (label-content-name-mismatch, WCAG 2.5.3 Label in
      // Name), and no sensible name contains an open-box glyph, so the cell
      // carries no text and the name says "(space)" in words. Every other cell
      // shows its character, which its name already contains.
      const isSpace = c === ' ';
      const display = isSpace ? '' : escapeHtml(c);
      const selected = i === flipIndex;
      return `<button type="button" class="flip-cell${selected ? ' flip-cell-active' : ''}${isSpace ? ' flip-cell-space' : ''}"
        data-flip-index="${i}" aria-pressed="${selected}"
        aria-label="${isSpace ? 'Space' : escapeHtml(c)}: flip character ${i + 1}">${display}</button>`;
    })
    .join('');
  return `<div class="flip-strip" role="group" aria-label="Click a character to flip it">${cells}</div>`;
}

// Thin wrappers over the single hashing source of truth in ./hashes, so the
// digests rendered here are produced by the exact code the test suite checks.
const sm3DigestHex = (bytes: Uint8Array): string => computeHex('sm3', bytes);
const sha256Hex = (bytes: Uint8Array): string => computeHex('sha256', bytes);
const sha512Hex = (bytes: Uint8Array): string => computeHex('sha512', bytes);
const sha3_256Hex = (bytes: Uint8Array): string => computeHex('sha3-256', bytes);
const sha3_512Hex = (bytes: Uint8Array): string => computeHex('sha3-512', bytes);
const streebogHex = (bytes: Uint8Array, size: DigestSize): string =>
  computeHex(size === 256 ? 'streebog256' : 'streebog512', bytes);
const kupynaHex = (bytes: Uint8Array, size: DigestSize): string =>
  computeHex(size === 256 ? 'kupyna256' : 'kupyna512', bytes);
const bashHex = (bytes: Uint8Array): string => computeHex('bash256', bytes);
const lshHex = (bytes: Uint8Array): string => computeHex('lsh256', bytes);

function changedHexBits(a: string, b: string): number {
  const maxLength = Math.max(a.length, b.length);
  let changed = 0;
  for (let i = 0; i < maxLength; i += 1) {
    const x = Number.parseInt(a[i] ?? '0', 16);
    const y = Number.parseInt(b[i] ?? '0', 16);
    const diff = x ^ y;
    changed += ((diff & 1) !== 0 ? 1 : 0)
      + ((diff & 2) !== 0 ? 1 : 0)
      + ((diff & 4) !== 0 ? 1 : 0)
      + ((diff & 8) !== 0 ? 1 : 0);
  }
  return changed;
}

function copyButton(resultKey: string, value: string): string {
  const copied = state.copyState.key === resultKey && state.copyState.status === 'copied';
  const errored = state.copyState.key === resultKey && state.copyState.status === 'error';
  const label = copied ? 'Copied' : errored ? 'Copy failed' : 'Copy digest';
  const text = copied ? 'Copied' : errored ? 'Copy failed' : 'Copy';
  return `<button class="copy-btn" aria-label="${label}" data-copy-key="${escapeHtml(resultKey)}" data-copy-value="${escapeHtml(value)}">${text}</button>`;
}

function hashRow(title: string, digest: string, key: string): string {
  return `
    <div class="card" role="status" aria-live="polite">
      <div class="result-header">
        <strong>${title}</strong>
        ${copyButton(key, digest)}
      </div>
      <div class="digest-block">${digest}</div>
    </div>
  `;
}

/** Renders `compared`, highlighting every hex nibble that differs from `reference`. */
function diffDigestHtml(reference: string, compared: string): string {
  let out = '';
  for (let i = 0; i < compared.length; i += 1) {
    const char = compared[i];
    if (reference[i] === char) {
      out += char;
    } else {
      out += `<span class="nibble-changed">${char}</span>`;
    }
  }
  return out;
}

/**
 * Avalanche comparison card: original digest, the digest after a one-character
 * input change with changed nibbles highlighted, and the bit-diffusion stat.
 * A strong hash should flip close to 50% of output bits from a tiny input edit.
 */
function avalancheCard(label: string, original: string, mutated: string, bits: number): string {
  const changed = changedHexBits(original, mutated);
  const pct = (changed / bits) * 100;
  const pctText = pct.toFixed(1);
  return `
    <div class="card">
      <div class="result-header"><strong>${label}</strong></div>
      <div class="digest-block">${original}</div>
      <div class="digest-block">${diffDigestHtml(original, mutated)}</div>
      <div class="avalanche-meter" role="img"
        aria-label="${changed} of ${bits} bits changed, ${pctText} percent">
        <span class="avalanche-fill" style="width: ${Math.min(pct, 100)}%"></span>
        <span class="avalanche-ideal" aria-hidden="true"></span>
      </div>
      <p class="small muted">Changed bits: <strong>${changed}</strong> / ${bits}
        (<strong>${pctText}%</strong> · expected average ≈ 50%)</p>
    </div>
  `;
}

function byteCount(bytes: Uint8Array): string {
  const n = bytes.length;
  return `<p class="small muted byte-count">Input length: <strong>${n}</strong> ${n === 1 ? 'byte' : 'bytes'} · ${n * 8} bits</p>`;
}

/** Hero trust chip reporting the live known-answer self-test outcome. */
function verificationBadge(): string {
  const ok = selfTest.failed === 0;
  const cls = ok ? 'badge badge-verified' : 'badge badge-failed';
  const icon = ok ? '✓' : '✕';
  const text = ok
    ? `${selfTest.passed}/${selfTest.total} selected known-answer checks passed`
    : `${selfTest.failed}/${selfTest.total} selected known-answer checks FAILED`;
  return `<span class="${cls}">${icon} ${text}</span>`;
}

/** Full known-answer table: input → authoritative source → live pass/fail. */
function verificationPanel(): string {
  // Split by provenance rather than totalled. Crypto++'s LSH vectors were
  // generated by the implementation this lab transcribed from, so counting them
  // alongside independently-published ones would dress cross-implementation
  // agreement up as conformance to the standard.
  const lshIndependent = lshChecks.filter((check) => check.independent);
  const lshCrossImpl = lshChecks.filter((check) => !check.independent);
  const lshCheckNote = lshChecksAgree
    ? `<span class="kat-pass">✓ ${lshIndependent.length} independent · ${lshCrossImpl.length} matched to Crypto++</span>`
    : `<span class="kat-fail">✕ ${lshCheckFailures} of ${lshChecks.length} LSH vectors FAILED</span>`;
  const bashCheckNote = bashChecksAgree
    ? `<span class="kat-pass">✓ ${bashChecks.length}/${bashChecks.length} published Bash vectors reproduced</span>`
    : `<span class="kat-fail">✕ ${bashCheckFailures} of ${bashChecks.length} Bash vectors FAILED</span>`;
  const rows = selfTest.results
    .map((r) => {
      const status = r.pass
        ? '<span class="kat-pass">✓ pass</span>'
        : '<span class="kat-fail">✕ fail</span>';
      return `<tr>
        <td><strong>${ALGORITHM_LABELS[r.vector.algorithm]}</strong></td>
        <td>${escapeHtml(r.vector.inputLabel)}</td>
        <td class="kat-source">${escapeHtml(r.vector.source)}</td>
        <td>${status}</td>
      </tr>`;
    })
    .join('');

  return `
    <div class="panel" style="margin-top: 1rem;">
      <h3>Known-answer verification</h3>
      <p class="small muted">
        Every digest in this lab is produced by the same module checked here. On load, the page recomputes
        ${selfTest.total} selected known-answer checks — <strong>${selfTest.passed}/${selfTest.total} passing</strong>.
        The Source column distinguishes examples from standards and other published reference values.
      </p>
      <!-- role + tabindex, not just overflow-x. Below 860px .comparison-table
           takes min-width:700px, so this wrapper scrolls and holds nothing
           focusable - a WCAG 2.1.1 failure that only exists at phone width, and
           the one axe reports as scrollable-region-focusable. role="region" is
           what makes the aria-label legal: on a role-less div it would be
           prohibited and silently discarded. Note this comment is inside a
           template literal, so it must contain no backtick. -->
      <div class="compare-table-wrap" role="region" tabindex="0" aria-label="Known-answer verification results, scrollable">
        <table class="comparison-table kat-table">
          <thead><tr><th scope="col">Algorithm</th><th scope="col">Input</th><th scope="col">Source</th><th scope="col">Self-test</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
      <p class="small muted" style="max-width:76ch;">
        <strong>One algorithm needs more than a row here.</strong> Bash is the only hash in this lab
        whose sponge is implemented in this repo rather than imported: the npm package the lab depends
        on ships a correct <code>bash-f</code> permutation but wraps it in a sponge that miscomputes
        the rate, and it fails 7 of the 11 hash vectors in STB 34.101.77 Annex A — all of them at or
        above one block, which is why its own test suite does not catch it. Only the empty-message
        vector, §A.3.1, has an input this table can print, so the other ten are recomputed on load
        too: <span id="bash-crosscheck">${bashCheckNote}</span>.
      </p>
      <p class="small muted" style="max-width:76ch;">
        <strong>So does the other one, and it is counted more carefully.</strong> LSH has no npm
        implementation at all — every package under that name is locality-sensitive hashing — so this
        lab writes it from the specification, which makes transcription the risk rather than a third
        party's bug. Its vectors come from two places, and they are <em>not</em> worth the same.
        <strong>Independent</strong> ones were published by someone other than the implementation
        these constants were transcribed from: Korea's own algorithm-validation vectors
        (<span id="lsh-source-pin">go-krypto <code>lsh256/testcases_{224,256}_test.go</code> @
        <code>478a2e9</code></span>, pinned by commit and blob hash so the citation stays checkable
        after the repository moves) and the <code>"abc"</code> reference digest from Wikipedia. They
        cover the empty message, exactly one block, and past one block, for both widths. The rest are Crypto++'s own test data, whose file
        header records that Crypto++ <em>generated</em> them — so they show this lab and Crypto++
        agree, which is not the same as showing either matches KS X 3262, a document this lab has not
        read. Hence two numbers rather than one:
        <span id="lsh-crosscheck">${lshCheckNote}</span>.
      </p>
    </div>
  `;
}

/**
 * Inline jargon gloss. Wraps a term in a native <abbr> with a title tooltip and
 * a dotted underline cue, so the definition is one hover/long-press away and is
 * also read by screen readers via the expanded title. Definitions are kept to
 * one plain-English line — the full contrast lives in "Constructions 101".
 */
const GLOSSARY: Record<string, string> = {
  'Merkle-Damgard':
    'Merkle–Damgård: build a hash by splitting the message into fixed blocks and chaining each block through a compression function, carrying a running state forward.',
  'Merkle–Damgård':
    'Merkle–Damgård: build a hash by splitting the message into fixed blocks and chaining each block through a compression function, carrying a running state forward.',
  sponge:
    'Sponge: absorb the message into one big internal state a few bytes at a time, then squeeze the digest back out of that state. The state is larger than the output, so the final chaining value is never exposed.',
  'wide-pipe':
    'Wide-pipe: keep an internal state that is wider (more bits) than the final digest, then truncate at the end. The extra width makes internal collisions harder to reach.',
  'S-box':
    'S-box (substitution box): a small fixed lookup table that non-linearly scrambles bytes. Its internal structure is a classic place to hide — or accidentally leak — weaknesses.',
  'Miyaguchi-Preneel':
    'Miyaguchi–Preneel: a standard recipe for turning a block cipher into a compression function by XOR-mixing the input block, the cipher output, and the previous state.',
  'Keccak-f[1600]':
    'Keccak-f[1600]: the 1600-bit permutation at the heart of SHA-3 — 24 rounds of five steps (θ, ρ, π, χ, ι) that stir the whole sponge state.',
  'length-extension':
    'Length-extension: given only H(secret‖message) and the length, an attacker can compute H(secret‖message‖padding‖extra) without knowing the secret — a Merkle–Damgård hazard sponges avoid.'
};

function gloss(term: string, display?: string): string {
  const def = GLOSSARY[term];
  const shown = display ?? term;
  if (!def) return escapeHtml(shown);
  return `<abbr class="gloss" tabindex="0" title="${escapeHtml(def)}">${escapeHtml(shown)}</abbr>`;
}

/**
 * Exhibit 0 — the ground floor. Defines what a hash IS in plain language and
 * lets the learner measure fixed length and diffusion. The accompanying text
 * introduces the separate computational goals of preimage and collision resistance. Every later
 * exhibit is anchored to this baseline.
 */
function renderIntroExhibit(): string {
  const bytes = encoder.encode(state.intro.input);
  const digest = sha256Hex(bytes);
  // Second live digest of a near-identical input, to show determinism +
  // unpredictability at once: same input → identical digest; tiny change → total scramble.
  const nudged = state.intro.input + '!';
  const nudgedDigest = sha256Hex(encoder.encode(nudged));
  const nudgedDiff = changedHexBits(digest, nudgedDigest);
  const nudgedPct = ((nudgedDiff / 256) * 100).toFixed(0);
  const n = bytes.length;

  return `
    <section class="panel intro-panel" aria-labelledby="intro-heading">
      <h2 id="intro-heading">Start here — what is a cryptographic hash?</h2>
      <p class="small muted" style="max-width:70ch;">
        Everything below compares national <em>hash functions</em>. A cryptographic hash is a
        function that takes any input — a word, a file, a whole disk image — and returns a short
        fixed-size fingerprint called a <strong>digest</strong>. Four properties make it useful:
      </p>
      <div class="grid-2 prop-grid">
        <div class="prop-card"><span class="prop-tag">1 · Deterministic</span>
          <p class="small">The same bytes always give the same digest. To verify a download, compare its digest with a trusted reference.</p></div>
        <div class="prop-card"><span class="prop-tag">2 · Fixed length</span>
          <p class="small">One byte or one gigabyte in, the digest is always the same size (256 bits here). The output length never grows with the input.</p></div>
        <div class="prop-card"><span class="prop-tag">3 · One-way</span>
          <p class="small">Given a randomly chosen digest, finding an input that hashes to it should be computationally infeasible. A short list of possible inputs can still be checked against a digest.</p></div>
        <div class="prop-card"><span class="prop-tag">4 · Collision-resistant</span>
          <p class="small">Finding two different inputs with the same digest should be computationally infeasible. Such pairs exist because the digest has a fixed size.</p></div>
      </div>

      <div class="intro-live">
        <label for="intro-input">Type a message to compare its SHA-256 digest before and after an edit</label>
        <textarea id="intro-input" rows="2" aria-describedby="intro-live-note"></textarea>
        <p id="intro-live-note" class="live-note"><span class="live-dot" aria-hidden="true"></span>Hashed live with SHA-256 in your browser.</p>
        <div class="card" role="status" aria-live="polite">
          <div class="result-header"><strong>SHA-256 digest</strong>
            <span class="badge fixed-len-badge">always 256 bits · 64 hex chars</span></div>
          <div class="digest-block">${digest}</div>
          <p class="small muted" style="margin:.4rem 0 0;">
            Your input is <strong>${n}</strong> ${n === 1 ? 'byte' : 'bytes'} (${n * 8} bits), yet the digest is
            <strong>always 256 bits</strong> — property 2. Type more and it will not get longer.
          </p>
        </div>
        <div class="card" style="margin-top:.7rem;">
          <div class="result-header"><strong>Now add one character:</strong> <code>${escapeHtml(nudged)}</code></div>
          <div class="digest-block">${diffDigestHtml(digest, nudgedDigest)}</div>
          <p class="small muted" style="margin:.4rem 0 0;">
            Appending <code>!</code> changed <strong>${nudgedDiff}/256</strong> output bits (${nudgedPct}%) in this pair.
            Restore the original bytes to get the original digest again.
          </p>
        </div>
      </div>

      <details class="explainer">
        <summary>Why can't I just reverse it? (one-wayness &amp; collisions)</summary>
        <p class="small">
          SHA-256 has 2<sup>256</sup> possible digest values. More possible messages than digest values means
          that some messages share a digest. This comparison measures how many output bits changed for these two
          messages. Establishing preimage and collision resistance requires evidence beyond examples.
        </p>
      </details>
    </section>
  `;
}

/**
 * Merkle–Damgård mechanism diagram: message blocks M1..M3 flow into a
 * compression function f, each chaining the previous state forward (IV → h1 →
 * h2 → digest). The final state IS the digest — highlighted to motivate why
 * length-extension is possible. This is a labelled SVG, not decoration: it
 * shows the actual data flow the prose describes.
 */
function mdDiagram(): string {
  return `
    <figure class="mech" role="group" aria-label="Merkle–Damgård construction: message blocks chained through a compression function">
      <svg viewBox="0 0 640 150" class="mech-svg" role="img"
        aria-label="Three message blocks M1, M2, M3 each feed a compression function f. Each f also takes the previous chaining state, starting from the initialization vector, and outputs the next state. The final state after the last block is the digest and is exposed.">
        <defs>
          <marker id="md-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M0 0L10 5L0 10z" fill="currentColor"/>
          </marker>
        </defs>
        <g class="mech-flow" font-size="13" text-anchor="middle">
          <!-- IV -->
          <rect class="mech-state" x="6" y="58" width="56" height="34" rx="6"/>
          <text x="34" y="80">IV</text>
          <!-- three f stages -->
          <g>
            <rect class="mech-msg" x="86" y="10" width="70" height="30" rx="6"/><text x="121" y="30">M1</text>
            <rect class="mech-f" x="86" y="56" width="70" height="38" rx="8"/><text x="121" y="80">f</text>
            <line class="mech-line" x1="62" y1="75" x2="86" y2="75" marker-end="url(#md-arrow)"/>
            <line class="mech-line" x1="121" y1="40" x2="121" y2="56" marker-end="url(#md-arrow)"/>
          </g>
          <g>
            <rect class="mech-msg" x="216" y="10" width="70" height="30" rx="6"/><text x="251" y="30">M2</text>
            <rect class="mech-f" x="216" y="56" width="70" height="38" rx="8"/><text x="251" y="80">f</text>
            <line class="mech-line" x1="156" y1="75" x2="216" y2="75" marker-end="url(#md-arrow)"/>
            <text x="186" y="70" class="mech-tag">h1</text>
            <line class="mech-line" x1="251" y1="40" x2="251" y2="56" marker-end="url(#md-arrow)"/>
          </g>
          <g>
            <rect class="mech-msg" x="346" y="10" width="70" height="30" rx="6"/><text x="381" y="30">M3</text>
            <rect class="mech-f" x="346" y="56" width="70" height="38" rx="8"/><text x="381" y="80">f</text>
            <line class="mech-line" x1="286" y1="75" x2="346" y2="75" marker-end="url(#md-arrow)"/>
            <text x="316" y="70" class="mech-tag">h2</text>
          </g>
          <!-- exposed digest -->
          <line class="mech-line" x1="416" y1="75" x2="470" y2="75" marker-end="url(#md-arrow)"/>
          <rect class="mech-digest" x="472" y="56" width="120" height="38" rx="8"/>
          <text x="532" y="80">digest = state</text>
        </g>
      </svg>
      <figcaption class="small muted">
        Blocks chain left-to-right; each compression <code>f</code> mixes a message block into the running state.
        The <strong>final state is handed out as the digest</strong> — so an attacker who knows it can keep chaining,
        which is the ${gloss('length-extension')} weakness.
      </figcaption>
    </figure>
  `;
}

/**
 * Sponge mechanism diagram: bytes are absorbed into a large state split into an
 * outer "rate" and a hidden "capacity", stirred by a permutation, then squeezed
 * out as the digest. The capacity is never output — visually the reason sponges
 * resist length-extension.
 */
function spongeDiagram(): string {
  return `
    <figure class="mech" role="group" aria-label="Sponge construction: absorb bytes into a wide state, then squeeze out the digest">
      <svg viewBox="0 0 640 170" class="mech-svg" role="img"
        aria-label="Message bytes are absorbed into the outer rate part of a wide state and stirred by a permutation P across several rounds. The inner capacity part is never exposed. The digest is then squeezed out of the rate. Because the capacity stays hidden, the final state is not revealed.">
        <defs>
          <marker id="sp-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M0 0L10 5L0 10z" fill="currentColor"/>
          </marker>
        </defs>
        <g font-size="13" text-anchor="middle">
          <!-- absorb inputs -->
          <rect class="mech-msg" x="8" y="20" width="60" height="26" rx="6"/><text x="38" y="38">bytes</text>
          <line class="mech-line" x1="68" y1="33" x2="110" y2="33" marker-end="url(#sp-arrow)"/>
          <text x="120" y="14" class="mech-tag">absorb</text>
          <!-- state: rate + capacity, two permutation stages -->
          <g>
            <rect class="mech-rate" x="110" y="20" width="80" height="30" rx="5"/><text x="150" y="40">rate</text>
            <rect class="mech-cap" x="110" y="52" width="80" height="46" rx="5"/><text x="150" y="80" class="mech-cap-t">capacity</text>
            <rect class="mech-perm" x="200" y="20" width="46" height="78" rx="8"/><text x="223" y="63">P</text>
            <line class="mech-line" x1="190" y1="59" x2="200" y2="59" marker-end="url(#sp-arrow)"/>
          </g>
          <g>
            <rect class="mech-rate" x="256" y="20" width="80" height="30" rx="5"/><text x="296" y="40">rate</text>
            <rect class="mech-cap" x="256" y="52" width="80" height="46" rx="5"/><text x="296" y="80" class="mech-cap-t">capacity</text>
            <rect class="mech-perm" x="346" y="20" width="46" height="78" rx="8"/><text x="369" y="63">P</text>
            <line class="mech-line" x1="336" y1="59" x2="346" y2="59" marker-end="url(#sp-arrow)"/>
          </g>
          <!-- squeeze -->
          <text x="440" y="14" class="mech-tag">squeeze</text>
          <line class="mech-line" x1="392" y1="35" x2="430" y2="35" marker-end="url(#sp-arrow)"/>
          <rect class="mech-digest" x="432" y="20" width="120" height="30" rx="6"/><text x="492" y="40">digest</text>
          <line class="mech-line" x1="392" y1="75" x2="430" y2="75"/>
          <text x="500" y="79" class="mech-cap-t">capacity stays hidden</text>
        </g>
      </svg>
      <figcaption class="small muted">
        Bytes are absorbed into the <strong>rate</strong> and stirred by permutation <code>P</code>; the
        <strong>capacity</strong> half is never output. Because the full state is never revealed, there is nothing to
        extend — sponges resist ${gloss('length-extension')} by construction.
      </figcaption>
    </figure>
  `;
}

/**
 * Wide-pipe Merkle–Damgård mechanism diagram (Kupyna, Grøstl-style): message
 * blocks are still chained through a compression function, but the chaining
 * state is twice the digest width and is never output directly — a final
 * output transformation Ω truncates it. That truncation, not absorb/squeeze,
 * is why a wide-pipe hash resists length-extension.
 */
function widePipeDiagram(): string {
  return `
    <figure class="mech" role="group" aria-label="Wide-pipe Merkle–Damgård construction: blocks chained through a double-width state, then truncated by an output transformation">
      <svg viewBox="0 0 640 150" class="mech-svg" role="img"
        aria-label="Message blocks M1 and M2 each feed a compression function f together with the previous chaining state, starting from the initialization vector. The chaining state is twice the digest width. After the last block an output transformation truncates the wide state down to the digest, so the full internal state is never exposed.">
        <defs>
          <marker id="wp-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M0 0L10 5L0 10z" fill="currentColor"/>
          </marker>
        </defs>
        <g class="mech-flow" font-size="13" text-anchor="middle">
          <rect class="mech-state" x="6" y="50" width="56" height="50" rx="6"/>
          <text x="34" y="80">IV</text>
          <g>
            <rect class="mech-msg" x="86" y="10" width="70" height="30" rx="6"/><text x="121" y="30">M1</text>
            <rect class="mech-f" x="86" y="50" width="70" height="50" rx="8"/><text x="121" y="80">f</text>
            <line class="mech-line" x1="62" y1="75" x2="86" y2="75" marker-end="url(#wp-arrow)"/>
            <line class="mech-line" x1="121" y1="40" x2="121" y2="50" marker-end="url(#wp-arrow)"/>
          </g>
          <g>
            <rect class="mech-msg" x="216" y="10" width="70" height="30" rx="6"/><text x="251" y="30">M2</text>
            <rect class="mech-f" x="216" y="50" width="70" height="50" rx="8"/><text x="251" y="80">f</text>
            <line class="mech-line" x1="156" y1="75" x2="216" y2="75" marker-end="url(#wp-arrow)"/>
            <text x="186" y="66" class="mech-tag">2n bits</text>
            <line class="mech-line" x1="251" y1="40" x2="251" y2="50" marker-end="url(#wp-arrow)"/>
          </g>
          <!-- wide state carried into the output transformation, never exposed -->
          <line class="mech-line" x1="286" y1="75" x2="346" y2="75" marker-end="url(#wp-arrow)"/>
          <text x="316" y="66" class="mech-tag">2n bits</text>
          <rect class="mech-cap" x="346" y="50" width="110" height="50" rx="8"/>
          <text x="401" y="72" class="mech-cap-t">output</text>
          <text x="401" y="90" class="mech-cap-t">transform &#937;</text>
          <line class="mech-line" x1="456" y1="75" x2="500" y2="75" marker-end="url(#wp-arrow)"/>
          <rect class="mech-digest" x="502" y="56" width="120" height="38" rx="8"/>
          <text x="562" y="80">digest = n bits</text>
        </g>
      </svg>
      <figcaption class="small muted">
        Blocks still chain left-to-right, but the running state is <strong>twice the digest width</strong> and the
        output transformation <code>&#937;</code> truncates it. Because the full internal state is never handed out,
        there is nothing for an attacker to keep chaining from — no ${gloss('length-extension')}.
      </figcaption>
    </figure>
  `;
}

/**
 * The mode selector and input box for one exhibit.
 *
 * Factored out because the parse-error branch has to render them too, and used
 * not to. An unparseable input replaced the ENTIRE exhibit panel with a single
 * warning callout — taking the mode selector and the textarea with it. So a
 * reader who switched an exhibit to Hex mode while ordinary prose was still in
 * the box was told the input was invalid and then left with no control to fix
 * it and no control to switch back; reloading the page was the only way out.
 * That is a dead end rather than an error message. WCAG 3.3.3 asks that a
 * detected input error come with a suggestion for correcting it, and a
 * suggestion the reader cannot act on is not one.
 */
function exhibitControls(prefix: string, mode: InputMode): string {
  return `
        <label for="${prefix}-mode">Input mode</label>
        <select id="${prefix}-mode">
          <option value="text" ${mode === 'text' ? 'selected' : ''}>Text</option>
          <option value="hex" ${mode === 'hex' ? 'selected' : ''}>Hex</option>
        </select>
        <label for="${prefix}-input">Input</label>
        <textarea id="${prefix}-input"></textarea>`;
}

/**
 * An exhibit that cannot parse its current input: its heading, the controls
 * needed to correct the input, and the reason it was rejected — in that order,
 * so the fix is reachable above the fold on a phone.
 */
function exhibitParseError(
  heading: string,
  prefix: string,
  mode: InputMode,
  message: string
): string {
  return `<div class="panel"><h2>${heading}</h2>${exhibitControls(prefix, mode)}<p class="callout warn">${message}</p></div>`;
}

function renderSm3Exhibit(): string {
  const parsed = parseInput(state.sm3.input, state.sm3.mode);
  if (!parsed.ok) {
    return exhibitParseError('Exhibit 1 — SM3 (China)', 'sm3', state.sm3.mode, parsed.error);
  }

  const original = parsed.bytes;
  // Interactive avalanche: the learner picks which single character to flip (or
  // the last one by default). In hex mode we fall back to the automatic
  // one-nibble flip since there is no clean per-character strip for raw hex.
  const interactive = state.sm3.mode === 'text';
  let mutatedInput: string;
  let flipIndex = 0;
  if (interactive) {
    const flip = flipCharAt(state.sm3.input, state.sm3.flip);
    mutatedInput = flip.mutated;
    flipIndex = flip.index;
  } else {
    mutatedInput = mutateInput(state.sm3.input, state.sm3.mode);
  }
  const mutatedParsed = parseInput(mutatedInput, state.sm3.mode);
  if (!mutatedParsed.ok) {
    return exhibitParseError('Exhibit 1 — SM3 (China)', 'sm3', state.sm3.mode, mutatedParsed.error);
  }

  const sm3Digest = sm3DigestHex(original);
  const shaDigest = sha256Hex(original);
  const sm3Mutated = sm3DigestHex(mutatedParsed.bytes);
  const shaMutated = sha256Hex(mutatedParsed.bytes);

  return `
    <div class="grid-2">
      <div class="panel">
        <h2>Exhibit 1 — SM3 (China)</h2>
        <p class="muted small">
          <strong>SM3</strong> is standardized in <strong>GM/T 0004-2012</strong>, <strong>GB/T 32905-2016</strong>, and ISO/IEC 10118-3.
          It is a 256-bit ${gloss('Merkle-Damgard', 'Merkle–Damgård')} hash with a 512-bit message block and 64 rounds —
          the same block-chaining family as SHA-256.
        </p>
        <details class="explainer">
          <summary>Constructions 101 — block-chaining vs sponge (the distinction this whole demo turns on)</summary>
          <div class="constr-101">
            <div>
              <strong>Merkle–Damgård</strong> (SM3, SHA-256, and — in ${gloss('wide-pipe')} form —
              Streebog and Kupyna): chop the message into fixed blocks and chain each one through a
              <em>compression function</em>, carrying a running state forward. Simple and fast — and
              when the final state <em>is</em> handed out as the digest (SM3, SHA-256) that exposes it
              to ${gloss('length-extension')}. Wide-pipe designs keep an internal state wider than the
              digest and finalize before output, so there is no full state to extend from.
            </div>
            <div>
              <strong>Sponge</strong> (SHA-3): ${gloss('sponge', 'absorb')} the message into one
              big internal state a few bytes at a time, then <em>squeeze</em> the digest out of it.
              The state is wider than the output, so the final chaining value is never revealed —
              which is why sponges are immune to length-extension by construction.
            </div>
          </div>
        </details>
        <label for="sm3-mode">Input mode</label>
        <select id="sm3-mode">
          <option value="text" ${state.sm3.mode === 'text' ? 'selected' : ''}>Text</option>
          <option value="hex" ${state.sm3.mode === 'hex' ? 'selected' : ''}>Hex</option>
        </select>
        <label for="sm3-input">Input</label>
        <textarea id="sm3-input"></textarea>
        ${byteCount(original)}
        <p class="live-note"><span class="live-dot" aria-hidden="true"></span>Digests recompute live as you type — both algorithms hash the same bytes.</p>
        <div id="sm3-result">${hashRow('SM3 (256-bit)', sm3Digest, 'sm3')}</div>
        <div id="sm3-sha-result">${hashRow('SHA-256 (256-bit)', shaDigest, 'sha256')}</div>
      </div>
      <div class="panel">
        <h3>How Merkle–Damgård actually works (SM3 &amp; SHA-256)</h3>
        <p class="small muted">Both hash the same way: split the message into 512-bit blocks and chain them through a compression function over 64 rounds. SM3 uses a distinct message expansion; SHA-256 uses its SSIG schedule — but the data flow is identical:</p>
        ${mdDiagram()}
        <div class="callout" style="margin-top: 0.8rem;">
          <strong>Design transparency note:</strong> SM3 design rationale is partially published. Wang Xiaoyun's team has strong cryptanalytic credibility,
          but full design criteria are not as openly documented as the AES process.
        </div>
        <div class="callout good" style="margin-top: 0.8rem;">
          <strong>Why this matters:</strong> SM3 is required in Chinese regulated environments with SM2 signatures and TLCP deployments.
          Engineers shipping into China need practical SM3 interoperability.
        </div>
      </div>
    </div>
    <div class="panel" style="margin-top: 1rem;">
      <h3>Avalanche demo — flip one character yourself</h3>
      <p class="small muted" style="max-width:72ch;">
        The meter counts how many digest bits differ between the two inputs.
        ${original.length === 0
          ? (interactive ? 'The empty text has no character to replace. This comparison appends a.' : 'The empty input has no bit to flip. This comparison adds one zero byte (00).')
          : (interactive
            ? 'Choose one Unicode code point to replace. A displayed symbol may contain several code points, and their UTF-8 encodings can span several bytes.'
            : 'The comparison toggles one bit in the first hexadecimal digit.')}
      </p>
      ${interactive ? flipStrip(state.sm3.input, flipIndex) : ''}
      <p class="small muted">Modified input: <code>${escapeHtml(mutatedInput)}</code> — <span class="nibble-changed">highlighted</span> nibbles differ from the original digest.</p>
      <div class="grid-2">
        ${avalancheCard('SM3', sm3Digest, sm3Mutated, 256)}
        ${avalancheCard('SHA-256', shaDigest, shaMutated, 256)}
      </div>
    </div>
  `;
}

function renderStreebogExhibit(): string {
  const parsed = parseInput(state.streebog.input, state.streebog.mode);
  if (!parsed.ok) {
    return exhibitParseError('Exhibit 2 — Streebog (Russia)', 'streebog', state.streebog.mode, parsed.error);
  }

  const currentSize = state.streebog.size;
  const streebogDigest = streebogHex(parsed.bytes, currentSize);
  const referenceDigest = currentSize === 256 ? sha256Hex(parsed.bytes) : sha512Hex(parsed.bytes);
  const changedInput = mutateInput(state.streebog.input, state.streebog.mode);
  const changedParsed = parseInput(changedInput, state.streebog.mode);
  if (!changedParsed.ok) {
    return exhibitParseError('Exhibit 2 — Streebog (Russia)', 'streebog', state.streebog.mode, changedParsed.error);
  }

  const streebogChanged = streebogHex(changedParsed.bytes, currentSize);
  const referenceChanged = currentSize === 256 ? sha256Hex(changedParsed.bytes) : sha512Hex(changedParsed.bytes);

  return `
    <div class="grid-2">
      <div class="panel">
        <h2>Exhibit 2 — Streebog (Russia)</h2>
        <p class="muted small">
          <strong>GOST R 34.11-2012</strong> (Streebog) replaced GOST R 34.11-94 and defines 256-bit and 512-bit digests.
          It uses a ${gloss('wide-pipe')} ${gloss('Merkle-Damgard', 'Merkle–Damgård')} structure with
          ${gloss('Miyaguchi-Preneel', 'Miyaguchi–Preneel')}-style compression built from an
          ${gloss('S-box')}-based block cipher — so like SM3 it chains blocks forward, but keeps a wider internal state.
        </p>
        <label for="streebog-mode">Input mode</label>
        <select id="streebog-mode">
          <option value="text" ${state.streebog.mode === 'text' ? 'selected' : ''}>Text</option>
          <option value="hex" ${state.streebog.mode === 'hex' ? 'selected' : ''}>Hex</option>
        </select>
        <label for="streebog-input">Input</label>
        <textarea id="streebog-input"></textarea>
        <label for="streebog-size">Output size</label>
        <select id="streebog-size">
          <option value="256" ${currentSize === 256 ? 'selected' : ''}>256-bit</option>
          <option value="512" ${currentSize === 512 ? 'selected' : ''}>512-bit</option>
        </select>
        ${byteCount(parsed.bytes)}
        <p class="live-note"><span class="live-dot" aria-hidden="true"></span>Digests recompute live as you type.</p>
        ${hashRow(`Streebog-${currentSize}`, streebogDigest, `streebog-${currentSize}`)}
        ${hashRow(currentSize === 256 ? 'SHA-256' : 'SHA-512', referenceDigest, `streebog-ref-${currentSize}`)}
      </div>
      <div class="panel">
        <h3>Mandatory ${gloss('S-box')} connection note</h3>
        <div class="callout warn">
          Streebog uses the same ${gloss('S-box')} as Kuznyechik. In 2019, Léo Perrin documented hidden structure in that S-box inconsistent
          with random generation. The same S-box controversy from Kuznyechik applies here. Use Streebog only when Russian GOST R 34.11-2012 compliance requires it.
        </div>
        <p class="small">
          See the related Kuznyechik discussion in World Ciphers Exhibit 4:
          <a href="https://systemslibrarian.github.io/crypto-lab-world-ciphers/" target="_blank" rel="noreferrer">crypto-lab-world-ciphers</a>
        </p>
        <div class="callout good">
          <strong>Why this matters:</strong> Russian regulated systems and digital signature workflows may mandate Streebog-256 or Streebog-512
          with GOST R 34.10-2012 signature profiles.
        </div>
      </div>
    </div>
    <div class="panel" style="margin-top: 1rem;">
      <h3>Avalanche demo</h3>
      <p class="small muted">Modified input: <code>${escapeHtml(changedInput)}</code>. <span class="nibble-changed">Highlighted</span> digits differ between the two digests.</p>
      <div class="grid-2">
        ${avalancheCard(`Streebog-${currentSize}`, streebogDigest, streebogChanged, currentSize)}
        ${avalancheCard(currentSize === 256 ? 'SHA-256' : 'SHA-512', referenceDigest, referenceChanged, currentSize)}
      </div>
    </div>
  `;
}

function renderKupynaExhibit(): string {
  const parsed = parseInput(state.kupyna.input, state.kupyna.mode);
  if (!parsed.ok) {
    return exhibitParseError('Exhibit 3 — Kupyna (Ukraine)', 'kupyna', state.kupyna.mode, parsed.error);
  }

  const currentSize = state.kupyna.size;
  const kupynaDigest = kupynaHex(parsed.bytes, currentSize);
  const sha3Digest = currentSize === 256 ? sha3_256Hex(parsed.bytes) : sha3_512Hex(parsed.bytes);

  const changedInput = mutateInput(state.kupyna.input, state.kupyna.mode);
  const changedParsed = parseInput(changedInput, state.kupyna.mode);
  if (!changedParsed.ok) {
    return exhibitParseError('Exhibit 3 — Kupyna (Ukraine)', 'kupyna', state.kupyna.mode, changedParsed.error);
  }
  const kupynaChanged = kupynaHex(changedParsed.bytes, currentSize);
  const sha3Changed = currentSize === 256 ? sha3_256Hex(changedParsed.bytes) : sha3_512Hex(changedParsed.bytes);

  return `
    <div class="grid-2">
      <div class="panel">
        <h2>Exhibit 3 — Kupyna (Ukraine)</h2>
        <p class="muted small">
          <strong>DSTU 7564:2014</strong> defines Kupyna, Ukraine's national hash standard, with byte-aligned
          output lengths from 8 to 512 bits. This lab demonstrates the 256-bit and 512-bit variants.
          See the <a href="https://okazymyrov.github.io/assets/attachments/articles/2015/58cb6bac0ab79a40bdf2ca16a5f6f8.pdf">designers’ specification, §3</a>.
          It is a ${gloss('wide-pipe')} ${gloss('Merkle-Damgard', 'Merkle–Damgård')} design in the style of the SHA-3 finalist
          Grøstl: blocks <em>are</em> chained, but through a compression function built from two permutations
          (T<sup>⊕</sup> and T<sup>+</sup>, borrowed from the Kalyna block cipher) over a 512-bit state for outputs up to 256 bits and a 1024-bit state for longer outputs,
          with a final output transformation that truncates it. It is not a ${gloss('sponge')} — the resistance to
          length-extension comes from the wide state and the output transformation, not from absorb-and-squeeze.
        </p>
        <label for="kupyna-mode">Input mode</label>
        <select id="kupyna-mode">
          <option value="text" ${state.kupyna.mode === 'text' ? 'selected' : ''}>Text</option>
          <option value="hex" ${state.kupyna.mode === 'hex' ? 'selected' : ''}>Hex</option>
        </select>
        <label for="kupyna-input">Input</label>
        <textarea id="kupyna-input"></textarea>
        <label for="kupyna-size">Output size</label>
        <select id="kupyna-size">
          <option value="256" ${currentSize === 256 ? 'selected' : ''}>256-bit</option>
          <option value="512" ${currentSize === 512 ? 'selected' : ''}>512-bit</option>
        </select>
        ${byteCount(parsed.bytes)}
        <p class="live-note"><span class="live-dot" aria-hidden="true"></span>Digests recompute live as you type.</p>
        ${hashRow(`Kupyna-${currentSize}`, kupynaDigest, `kupyna-${currentSize}`)}
        ${hashRow(currentSize === 256 ? 'SHA-3-256' : 'SHA-3-512', sha3Digest, `kupyna-ref-${currentSize}`)}
      </div>
      <div class="panel">
        <h3>How Kupyna actually works — wide-pipe chaining, not a sponge</h3>
        <p class="small muted">Kupyna does chain blocks, like SM3 and SHA-256 — but over a 512-bit state for outputs up to 256 bits and a 1024-bit state for longer outputs, and it never hands that state out directly. A final output transformation truncates it:</p>
        ${widePipeDiagram()}
        <ul class="small">
          <li>Kupyna is a ${gloss('wide-pipe')} ${gloss('Merkle-Damgard', 'Merkle–Damgård')} hash, structurally close to the SHA-3 finalist Grøstl — <strong>not</strong> a ${gloss('sponge')}. SHA-3 and Bash are the sponges in this comparison; Kupyna is the wide-pipe alternative.</li>
          <li>Its compression step is <code>h<sub>i</sub> = T<sup>⊕</sup>(h<sub>i−1</sub> ⊕ m<sub>i</sub>) ⊕ T<sup>+</sup>(m<sub>i</sub>) ⊕ h<sub>i−1</sub></code>, built from two permutations taken from the Kalyna block cipher (DSTU 7624:2014).</li>
          <li>Kupyna-256 uses a 512-bit state with 10 rounds per permutation; Kupyna-512 uses a 1024-bit state with 14 rounds.</li>
          <li>SHA-3 uses ${gloss('Keccak-f[1600]')} with 24 rounds of θ (theta), ρ (rho), π (pi), χ (chi), and ι (iota).</li>
          <li>Both avoid ${gloss('length-extension')}, but for different reasons: SHA-3 never exposes the sponge capacity, while Kupyna truncates a doubled-width state in its output transformation.</li>
          <li>Kupyna targets efficient hardware and 64-bit software without large lookup tables.</li>
        </ul>
        <div class="callout">
          The <a href="https://online.budstandart.com/ua/catalog/doc-page?id_doc=66229">national catalog</a>
          records adoption on December 2, 2014 and an effective date of April 1, 2015 for DSTU 7564:2014.
        </div>
        <div class="callout good" style="margin-top: 0.8rem;">
          <strong>Why this matters:</strong> Kupyna is both a technical primitive and a policy statement about standards independence.
        </div>
      </div>
    </div>
    <div class="panel" style="margin-top: 1rem;">
      <h3>Avalanche demo</h3>
      <p class="small muted">Modified input: <code>${escapeHtml(changedInput)}</code>. <span class="nibble-changed">Highlighted</span> digits differ between the two digests.</p>
      <div class="grid-2">
        ${avalancheCard(`Kupyna-${currentSize}`, kupynaDigest, kupynaChanged, currentSize)}
        ${avalancheCard(currentSize === 256 ? 'SHA-3-256' : 'SHA-3-512', sha3Digest, sha3Changed, currentSize)}
      </div>
    </div>
  `;
}

/* ==========================================================================
   Exhibit 5 — Break it.
   Two labs that RUN attacks rather than describing them: a real Merkle–Damgård
   length-extension forgery against SM3 and SHA-256, and a real birthday
   collision search on truncated digests. Every verdict on this tab is computed
   from the attempt the learner just made.
   ========================================================================== */

const RESISTANT_LINEUP = ['sha3-256', 'bash256', 'kupyna256', 'lsh256', 'streebog256', 'hmac-sha256'] as const;

function renderExtensionResult(attempt: ExtensionAttempt): string {
  const forged = attempt.forged;
  const cls = forged ? 'callout warn attack-verdict' : 'callout good attack-verdict';
  const headline = forged
    ? `FORGED — the tag was extended without the secret`
    : `NOT FORGED — the guessed secret length was wrong`;
  const detail = forged
    ? `The attack loaded the published tag back into ${ALGORITHM_LABELS[attempt.algorithm]}'s
       compression function, appended ${attempt.suffix.length} suffix
       ${attempt.suffix.length === 1 ? 'byte' : 'bytes'}, and produced a tag that matches what the
       server computes for the extended message — byte for byte. The secret was never used to build it.`
    : `You guessed the secret was ${attempt.guessedSecretLength}
       ${attempt.guessedSecretLength === 1 ? 'byte' : 'bytes'}; it is actually
       ${attempt.actualSecretLength}. The glue padding was therefore built for the wrong length, so the
       resumed state was fed the wrong bytes and the forged tag does not match. The attack needs the
       length — but only the length, and an attacker can simply try every plausible one.`;

  return `
    <div class="${cls}" data-attack-result="${forged ? 'forged' : 'not-forged'}">
      <strong>${headline}</strong>
      <p class="small" style="margin:.4rem 0 0;">${detail}</p>
    </div>
    <div class="attack-rows">
      <div class="attack-row">
        <span class="attack-key">Published tag</span>
        <code class="attack-val" id="attack-known-tag">${attempt.tag}</code>
      </div>
      <div class="attack-row">
        <span class="attack-key">Glue padding the attacker rebuilt</span>
        <code class="attack-val">${attempt.gluePaddingHex.slice(0, 96)}${attempt.gluePaddingHex.length > 96 ? '…' : ''}</code>
      </div>
      <div class="attack-row">
        <span class="attack-key">Forged message (what the server would see)</span>
        <code class="attack-val">${escapeHtml(attempt.forgedMessagePreview)}</code>
      </div>
      <div class="attack-row">
        <span class="attack-key">Forged tag (attacker, no secret)</span>
        <code class="attack-val" id="attack-forged-tag">${attempt.forgedTag}</code>
      </div>
      <div class="attack-row">
        <span class="attack-key">Server's real tag for that message</span>
        <code class="attack-val" id="attack-server-tag">${diffDigestHtml(attempt.forgedTag, attempt.serverTag)}</code>
      </div>
    </div>`;
}

/**
 * One row per construction: why the attack has no entry point, what the design
 * ADDS to stop it (often nothing), how many state bits the digest withholds,
 * and the measured outcome.
 *
 * The countermeasure cell is the load-bearing one. Bash and SHA-3 add nothing —
 * and so does SHA-256, which is forged in the panel above. Printing `none` in
 * all three places is the point: the difference between them is the withheld-
 * bits column beside it, not a defence one of them bolted on.
 */
function renderResistanceRows(results: ResistanceResult[]): string {
  return results
    .map(
      (r) => `
      <tr data-resist-row="${r.algorithm}">
        <td><strong>${escapeHtml(r.label)}</strong></td>
        <td class="small">${escapeHtml(r.reason)}</td>
        <td class="small" data-countermeasure="${r.construction.countermeasure === null ? 'none' : 'added'}">
          ${r.construction.countermeasure === null
            ? '<em>none — and none needed</em>'
            : escapeHtml(r.construction.countermeasure)}
        </td>
        <td class="small" data-withheld-bits="${r.unexposedStateBits}">
          <strong>${r.unexposedStateBits}</strong> of ${r.construction.stateBits}
        </td>
        <td data-resist-outcome="${r.forged ? 'forged' : 'held'}">
          ${r.forged
            ? '<span class="kat-fail">✕ FORGED — this must not happen</span>'
            : '<span class="kat-pass">✓ held — tags differ</span>'}
        </td>
      </tr>`,
    )
    .join('');
}

/**
 * The lab's negative claim (template §4.1d), rendered only once the resistance
 * lineup has actually been run — so it is attached to a measured state rather
 * than standing as prose on an untouched page.
 *
 * The claim names a property Bash does NOT have: any length-extension
 * countermeasure whatsoever. The fixture is the state where every verdict on
 * screen reads success — five constructions held, the forgery above succeeded
 * against SHA-256, the self-test and both cross-checks are green — and the
 * limitation is on screen in that same state: "held" for Bash means the attack
 * has no entry point, not that the tag is authenticated.
 *
 * Every number here comes from `noDefenceEvidence()`, which computes them from
 * the construction geometry. Nothing in this string states a quantity of its own.
 */
function renderNegativeClaim(): string {
  const evidence = noDefenceEvidence();
  const { immune, forgeable } = evidence;
  // A claim about what Bash does not need is only worth making if this repo's
  // Bash is the one the standard describes. If the published-vector check ever
  // failed, the page withdraws the claim rather than restating it over a
  // primitive it can no longer vouch for.
  if (!bashChecksAgree) {
    return `
    <div class="callout warn attack-verdict" data-negative-claim="withdrawn">
      <strong>CLAIM WITHDRAWN — the Bash implementation no longer reproduces its published vectors.</strong>
      <p class="small" style="margin:.4rem 0 0;">
        ${bashCheckFailures} of ${bashChecks.length} STB 34.101.77 vectors failed on this load, so nothing
        is claimed about what this construction does or does not need.
      </p>
    </div>`;
  }
  return `
    <div class="callout attack-verdict negative-claim" data-negative-claim="no-countermeasure">
      <strong>NO DEFENCE — AND NOTHING TO DEFEND.</strong>
      <p class="small" style="margin:.4rem 0 0;">
        ${escapeHtml(immune.label)} carries <strong>no length-extension countermeasure at all</strong> —
        no length encoding, no checksum, no output transformation.
        <strong>Neither does ${escapeHtml(forgeable.label)}</strong>, and ${escapeHtml(forgeable.label)} is
        forged in the panel above. So the absence of a defence is not what saves the sponge, and this page
        will not dress it up as one.
      </p>
      <p class="small" style="margin:.4rem 0 0;">
        What separates them is measured, not argued — how much internal state the published digest
        <em>withholds</em>:
        ${escapeHtml(forgeable.label)} withholds
        <strong id="claim-forgeable-withheld">${forgeable.unexposedStateBits}</strong>
        of <span id="claim-forgeable-state">${forgeable.stateBits}</span> bits — the digest
        <em>is</em> the chaining state, which is exactly the precondition the forgery needs —
        while ${escapeHtml(immune.label)} withholds
        <strong id="claim-immune-withheld">${immune.unexposedStateBits}</strong>
        of <span id="claim-immune-state">${immune.stateBits}</span>.
        There is no countermeasure on either side; there is only a construction that hands out its
        state and one that does not.
      </p>
      <p class="small" style="margin:.4rem 0 0;">
        <strong>And what that absence does not buy is authentication.</strong> A green row for
        ${escapeHtml(immune.label)} below means this attack has <em>no entry point</em> — not that
        <code>tag = bash256(secret ‖ message)</code> is a sound MAC. Nothing on this page tests it as one.
        HMAC remains the portable answer.
      </p>
    </div>`;
}

function renderCollisionResult(result: CollisionResult): string {
  const verdict = collisionVerdict(result);
  const cls =
    verdict.kind === 'collision' ? 'callout warn attack-verdict' : 'callout attack-verdict';
  const body =
    verdict.kind === 'collision'
      ? `
      <div class="attack-rows">
        <div class="attack-row"><span class="attack-key">Input A</span><code class="attack-val">${escapeHtml(result.inputA ?? '')}</code></div>
        <div class="attack-row"><span class="attack-key">Input B</span><code class="attack-val">${escapeHtml(result.inputB ?? '')}</code></div>
        <div class="attack-row"><span class="attack-key">Shared first ${result.bits} bits</span><code class="attack-val">${result.truncatedHex ?? ''}…</code></div>
        <div class="attack-row"><span class="attack-key">Full digest A</span><code class="attack-val" id="collision-digest-a">${result.digestA ?? ''}</code></div>
        <div class="attack-row"><span class="attack-key">Full digest B</span><code class="attack-val" id="collision-digest-b">${diffDigestHtml(result.digestA ?? '', result.digestB ?? '')}</code></div>
      </div>
      <p class="small muted" style="margin:.5rem 0 0;">
        The two full digests above are <strong>different</strong> — highlighted where they diverge.
        Only the truncated prefix collides. That is the whole point: truncation is what made this
        findable, and the untruncated function is untouched.
      </p>`
      : '';

  return `
    <div class="${cls}" data-collision-verdict="${verdict.kind}">
      <strong>${escapeHtml(verdict.headline)}</strong>
      <p class="small" style="margin:.4rem 0 0;">${escapeHtml(verdict.detail)}</p>
    </div>
    <p class="small muted" style="margin:.5rem 0 0;">
      Measured: <strong id="collision-hashes">${result.hashes.toLocaleString()}</strong> hashes in
      ${result.elapsedMs} ms · birthday expectation
      <strong>${Math.round(result.expected).toLocaleString()}</strong> · budget
      ${result.budget.toLocaleString()}.
    </p>
    ${body}`;
}

function renderBreakItExhibit(): string {
  const b = state.break;
  const algoOptions = EXTENDABLE_ALGORITHMS.map(
    (id) => `<option value="${id}" ${b.algorithm === id ? 'selected' : ''}>${ALGORITHM_LABELS[id]}</option>`,
  ).join('');
  const collisionOptions = (Object.keys(ALGORITHM_LABELS) as AlgorithmId[])
    .map((id) => `<option value="${id}" ${b.collisionAlgorithm === id ? 'selected' : ''}>${ALGORITHM_LABELS[id]}</option>`)
    .join('');

  const crossCheckNote = crossChecksAgree
    ? `<span class="kat-pass">✓ ${crossChecks.length}/${crossChecks.length} agree</span>`
    : `<span class="kat-fail">✕ ${crossChecks.filter((c) => !c.agrees).length} disagree — no forgery is claimed</span>`;

  return `
    <div class="panel">
      <h2>Exhibit 5 — Break it: length extension, for real</h2>
      <p class="small muted" style="max-width:74ch;">
        Every other exhibit tells you that ${gloss('Merkle-Damgard', 'Merkle–Damgård')} hashes hand out
        their final chaining state as the digest, and that this exposes
        ${gloss('length-extension')}. Here you do it. A server authenticates messages with the naive
        construction <code>tag = H(secret ‖ message)</code> and publishes the message and the tag —
        never the secret. Given only those, plus a guess at the secret's <em>length</em>, the attack
        below appends whatever you like and produces a tag the server accepts.
      </p>
      <p class="small muted" style="max-width:74ch;">
        <strong>How this is kept honest.</strong> The attack needs a hash it can resume from an
        arbitrary state, which no library exposes, so <code>src/length-extension.ts</code>
        reimplements the SHA-256 and SM3 compression functions from FIPS 180-4 and GM/T 0004-2012.
        Those reimplementations are cross-checked against the audited libraries the rest of this lab
        uses on every page load: ${crossCheckNote}. The forging routine is handed only the tag, the
        guessed length and the suffix — it is never passed the secret, so "no secret required" is a
        fact about its signature, not a claim in prose.
      </p>

      <div class="grid-2 attack-controls">
        <div>
          <label for="break-algorithm">Algorithm (must be narrow-pipe Merkle–Damgård)</label>
          <select id="break-algorithm">${algoOptions}</select>
          <label for="break-secret">Server's secret (the attacker never sees this)</label>
          <input id="break-secret" type="text" value="${escapeHtml(b.secret)}" />
          <label for="break-message">Published message</label>
          <input id="break-message" type="text" value="${escapeHtml(b.message)}" />
        </div>
        <div>
          <label for="break-suffix">Suffix to append (your forgery)</label>
          <input id="break-suffix" type="text" value="${escapeHtml(b.suffix)}" />
          <label for="break-length">Guessed secret length, in bytes</label>
          <input id="break-length" type="number" min="0" max="4096" step="1" value="${b.guessedSecretLength}" />
          <p class="small muted" style="margin:.35rem 0 0;">
            The real secret is ${encoder.encode(b.secret).length} bytes. Set this wrong and the
            forgery fails — the attack needs the length, though an attacker can simply try each one.
          </p>
        </div>
      </div>
      <div class="attack-buttons">
        <button type="button" class="attack-button" id="break-run">Run the attack</button>
        <button type="button" class="attack-button secondary" id="break-run-wrong">Run it with the wrong length</button>
      </div>
      <div id="break-output" role="status" aria-live="polite">
        ${b.attempt
          ? renderExtensionResult(b.attempt)
          : '<p class="small muted">Nothing has been run yet, so no forgery is claimed.</p>'}
      </div>
    </div>

    <div class="panel" style="margin-top:1rem;">
      <h3>The same attack against the constructions that resist it</h3>
      <p class="small muted" style="max-width:74ch;">
        For a ${gloss('sponge')}, a ${gloss('wide-pipe')} hash, or a hash whose finalization folds in
        the message length and a checksum, the attack above <em>cannot be assembled at all</em> —
        there is no chaining state to load. What the page can compute, and does, is the closest
        analogue available to an attacker with no internal state: continue from the published tag and
        compare against what the server produces. It must never match.
      </p>
      <p class="small muted" style="max-width:74ch;">
        Read the <strong>Countermeasure</strong> column before the verdict. Two of these constructions
        add a specific mechanism to stop length extension; the rest add nothing whatsoever — the same
        nothing SHA-256 has in the panel above, where the forgery succeeds. The column beside it is
        what actually decides the outcome: how many bits of internal state the published digest never
        reveals.
      </p>
      <!-- role + tabindex, not just overflow-x. Below 860px .comparison-table
           takes min-width:700px, so this wrapper scrolls and holds nothing
           focusable - a WCAG 2.1.1 failure that only exists at phone width, and
           the one axe reports as scrollable-region-focusable. role="region" is
           what makes the aria-label legal: on a role-less div it would be
           prohibited and silently discarded. Note this comment is inside a
           template literal, so it must contain no backtick. -->
      <div class="compare-table-wrap" role="region" tabindex="0" aria-label="Length-extension resistance by construction, scrollable">
        <table class="comparison-table">
          <thead><tr><th scope="col">Construction</th><th scope="col">Why the attack has no entry point</th><th scope="col">Countermeasure the design adds</th><th scope="col">State bits the digest withholds</th><th scope="col">Measured result</th></tr></thead>
          <tbody id="break-resist-body">
            ${b.resistance
              ? renderResistanceRows(b.resistance)
              : '<tr><td colspan="5" class="small muted">Press the button below to run it.</td></tr>'}
          </tbody>
        </table>
      </div>
      <div class="attack-buttons">
        <button type="button" class="attack-button" id="break-run-resistant">Try the attack on SHA-3, Bash, Kupyna, LSH, Streebog and HMAC</button>
      </div>
      <div id="break-negative-claim">
        ${b.resistance ? renderNegativeClaim() : ''}
      </div>
    </div>

    <div class="panel" style="margin-top:1rem;">
      <h3>Collision resistance, at a width you can actually attack</h3>
      <p class="small muted" style="max-width:74ch;">
        Nobody can show you a full SHA-256 collision. But truncate a digest to a few dozen bits and
        the birthday bound becomes something you can watch happen: the work scales as
        <strong>2<sup>n/2</sup></strong>, not 2<sup>n</sup>. The search below hashes real distinct
        inputs with the same implementations as every other panel, stops at the first genuine
        collision, and rechecks it — the two inputs must differ, their truncated prefixes must match,
        and their full digests must not.
      </p>
      <div class="grid-2 attack-controls">
        <div>
          <label for="collision-algorithm">Algorithm</label>
          <select id="collision-algorithm">${collisionOptions}</select>
        </div>
        <div>
          <label for="collision-bits">Truncate to (bits)</label>
          <input id="collision-bits" type="number" min="${MIN_TRUNCATION_BITS}" max="${MAX_TRUNCATION_BITS}" step="1" value="${b.collisionBits}" />
          <p class="small muted" style="margin:.35rem 0 0;">
            Expected work at this width: about
            <strong>${Math.round(expectedHashes(b.collisionBits)).toLocaleString()}</strong> hashes
            (√(π/2·2<sup>${b.collisionBits}</sup>)). Above ${MAX_TRUNCATION_BITS} bits the search would
            hang the page, so the control stops there rather than offering a search it cannot finish.
          </p>
        </div>
      </div>
      <div class="attack-buttons">
        <button type="button" class="attack-button" id="collision-run">Search for a collision</button>
        <button type="button" class="attack-button secondary" id="collision-run-starved">Search with a 50-hash budget</button>
      </div>
      <div id="collision-output" role="status" aria-live="polite">
        ${b.collision
          ? renderCollisionResult(b.collision)
          : '<p class="small muted">No search has been run yet, so no collision is claimed.</p>'}
      </div>
    </div>
  `;
}

function renderAnchorsExhibit(): string {
  const parsed = parseInput(state.anchors.input, state.anchors.mode);
  if (!parsed.ok) {
    return exhibitParseError('Exhibit 4 — SHA-256 and SHA-3 Anchors', 'anchors', state.anchors.mode, parsed.error);
  }

  const digests = {
    'SHA-256': sha256Hex(parsed.bytes),
    'SHA-3-256': sha3_256Hex(parsed.bytes),
    SM3: sm3DigestHex(parsed.bytes),
    'Streebog-256': streebogHex(parsed.bytes, 256),
    'Kupyna-256': kupynaHex(parsed.bytes, 256),
    'Bash-256': bashHex(parsed.bytes),
    'LSH-256': lshHex(parsed.bytes)
  };

  const changedInput = mutateInput(state.anchors.input, state.anchors.mode);
  const changedParsed = parseInput(changedInput, state.anchors.mode);
  if (!changedParsed.ok) {
    return exhibitParseError('Exhibit 4 — SHA-256 and SHA-3 Anchors', 'anchors', state.anchors.mode, changedParsed.error);
  }

  const changedDigests = {
    'SHA-256': sha256Hex(changedParsed.bytes),
    'SHA-3-256': sha3_256Hex(changedParsed.bytes),
    SM3: sm3DigestHex(changedParsed.bytes),
    'Streebog-256': streebogHex(changedParsed.bytes, 256),
    'Kupyna-256': kupynaHex(changedParsed.bytes, 256),
    'Bash-256': bashHex(changedParsed.bytes),
    'LSH-256': lshHex(changedParsed.bytes)
  };

  const outputCards = Object.entries(digests)
    .map(([name, digest]) => hashRow(name, digest, `anchors-${name}`))
    .join('');

  const avalancheRows = Object.entries(digests)
    .map(([name, digest]) => {
      const changed = changedDigests[name as keyof typeof changedDigests];
      const bitsChanged = changedHexBits(digest, changed);
      const pct = ((bitsChanged / 256) * 100).toFixed(1);
      return `<tr><td>${name}</td><td>${bitsChanged} / 256</td><td>${pct}%</td></tr>`;
    })
    .join('');

  return `
    <div class="grid-2">
      <div class="panel">
        <h2>Exhibit 4 — SHA-256 and SHA-3 as Reference Anchors</h2>
        <label for="anchors-mode">Input mode</label>
        <select id="anchors-mode">
          <option value="text" ${state.anchors.mode === 'text' ? 'selected' : ''}>Text</option>
          <option value="hex" ${state.anchors.mode === 'hex' ? 'selected' : ''}>Hex</option>
        </select>
        <label for="anchors-input">Input</label>
        <textarea id="anchors-input"></textarea>
        ${byteCount(parsed.bytes)}
        <p class="live-note"><span class="live-dot" aria-hidden="true"></span>One input, seven real digests, recomputed live: SHA-256, SHA-3-256, SM3, Streebog-256, Kupyna-256, Bash-256, LSH-256.</p>
      </div>
      <div class="panel">
        <h3>Reference summary</h3>
        <ul>
          <li><strong>SHA-256</strong> — FIPS 180-4, ${gloss('Merkle-Damgard', 'Merkle–Damgård')}, 64 rounds, widely deployed in TLS and software signing.</li>
          <li><strong>SHA-3</strong> — FIPS 202, ${gloss('sponge')} construction over ${gloss('Keccak-f[1600]')}, 24 rounds, open competition lineage.</li>
        </ul>
        <p class="small muted">SHA-3 and Bash are the two ${gloss('sponge', 'sponges')} in this lab — every other algorithm here chains blocks:</p>
        ${spongeDiagram()}
      </div>
    </div>
    <div class="grid-2" style="margin-top: 1rem;">${outputCards}</div>
    <div class="panel" style="margin-top: 1rem;">
      <h3>Seven-way avalanche snapshot</h3>
      <p class="small muted">Modified input used for comparison: <code>${escapeHtml(changedInput)}</code> — about half the digest bits are expected to change on average across many pairs.</p>
      <!-- role + tabindex, not just overflow-x. Below 860px .comparison-table
           takes min-width:700px, so this wrapper scrolls and holds nothing
           focusable - a WCAG 2.1.1 failure that only exists at phone width, and
           the one axe reports as scrollable-region-focusable. role="region" is
           what makes the aria-label legal: on a role-less div it would be
           prohibited and silently discarded. Note this comment is inside a
           template literal, so it must contain no backtick. -->
      <div class="compare-table-wrap" role="region" tabindex="0" aria-label="Seven-way avalanche snapshot, scrollable">
        <table class="comparison-table">
          <thead><tr><th scope="col">Algorithm</th><th scope="col">Changed bits after one edit</th><th scope="col">Diffusion</th></tr></thead>
          <tbody>${avalancheRows}</tbody>
        </table>
      </div>
    </div>
  `;
}

function renderDecisionExhibit(): string {
  return `
    <div class="panel">
      <h2>Exhibit 6 — Seven-Way Comparison and Decision Tree</h2>
      <!-- role + tabindex, not just overflow-x. Below 860px .comparison-table
           takes min-width:700px, so this wrapper scrolls and holds nothing
           focusable - a WCAG 2.1.1 failure that only exists at phone width, and
           the one axe reports as scrollable-region-focusable. role="region" is
           what makes the aria-label legal: on a role-less div it would be
           prohibited and silently discarded. Note this comment is inside a
           template literal, so it must contain no backtick. -->
      <div class="compare-table-wrap" role="region" tabindex="0" aria-label="Seven-way comparison of hash standards, scrollable">
        <table class="comparison-table">
          <thead>
            <tr>
              <th scope="col">Property</th>
              <th scope="col">SM3</th>
              <th scope="col">Streebog-256/512</th>
              <th scope="col">Kupyna-256/512</th>
              <th scope="col">Bash-256/384/512</th>
              <th scope="col">LSH-256-224/256</th>
              <th scope="col">SHA-256</th>
              <th scope="col">SHA-3-256</th>
            </tr>
          </thead>
          <tbody>
            <tr><th scope="row">Country</th><td>China</td><td>Russia</td><td>Ukraine</td><td>Belarus</td><td>South Korea</td><td>USA (NIST)</td><td>USA (NIST)</td></tr>
            <tr><th scope="row">Dates</th><td>2010</td><td>2012</td><td>2014 edition; effective 2015</td><td>2016</td><td>Developed 2014; <a href="https://www.kssn.net/search/stddetail.do?itemNo=K001010120989">KS issued 2018</a>, confirmed 2023</td><td>2001</td><td>2015</td></tr>
            <tr><th scope="row">Output sizes</th><td>256-bit</td><td>256 / 512-bit</td><td>8 to 512 bits in 8-bit steps <span class="small muted">(256 and 512 in this lab)</span></td><td>256 / 384 / 512-bit</td><td>224 / 256-bit <span class="small muted">(LSH-512 family not in this lab)</span></td><td>256-bit</td><td>224/256/384/512</td></tr>
            <tr><th scope="row">Construction</th><td>Merkle-Damgard</td><td>Wide-pipe MD</td><td>Wide-pipe MD (Grostl-like)</td><td>Sponge (1536-bit state)</td><td>Wide-pipe (512-bit CV, XOR-fold)</td><td>Merkle-Damgard</td><td>Sponge</td></tr>
            <tr><th scope="row">ISO standardized</th><td>Yes</td><td>Yes</td><td>No (DSTU)</td><td>No (STB)</td><td>No (KS)</td><td>Yes</td><td>Yes</td></tr>
            <tr><th scope="row">Design transparency</th><td>Partial</td><td>S-box opaque concern</td><td>Published</td><td>Published</td><td>Published</td><td>Published</td><td>Published</td></tr>
            <tr><th scope="row">Known practical breaks</th><td>None publicly known</td><td>None publicly known</td><td>None publicly known</td><td>None publicly known</td><td>None publicly known</td><td>None publicly known</td><td>None publicly known</td></tr>
            <tr><th scope="row">Use when</th><td>China compliance</td><td>Russian GOST compliance</td><td>Ukrainian DSTU compliance</td><td>Belarusian STB compliance</td><td>Korean KS compliance</td><td>General use</td><td>New designs</td></tr>
            <tr><th scope="row">Trust level <span class="editorial-tag" title="Author's editorial judgment, not a measurement">opinion<sup>†</sup></span></th>
              <td>Medium-High<sup>a</sup></td><td>Use with caution<sup>b</sup></td><td>High<sup>c</sup></td><td data-trust-grade="bash256">High<sup>e</sup></td><td data-trust-grade="lsh256">High<sup>f</sup></td><td>High<sup>d</sup></td><td>High<sup>d</sup></td></tr>
          </tbody>
        </table>
      </div>
      <p class="small muted" style="margin:.6rem 0 0;">
        <sup>†</sup> <strong>Trust level is editorial opinion, not a measured quantity.</strong> Every column above it
        (construction, output size, standardization) is a fact; these grades are one engineer's read of the published
        cryptanalysis and design transparency. Reasonable experts differ. The reasoning behind each:
      </p>
      <details class="explainer" style="margin-top:.5rem;">
        <summary>How each trust grade was derived</summary>
        <ul class="small trust-notes">
          <li><sup>a</sup> <strong>SM3 — Medium-High.</strong> No practical break; strong cryptanalytic pedigree (Wang Xiaoyun's team). Marked down only because the full design rationale is less openly documented than the AES/SHA-3 competition processes.</li>
          <li><sup>b</sup> <strong>Streebog — Use with caution.</strong> Perrin (2019) showed the shared Kuznyechik ${gloss('S-box')} has hidden structure inconsistent with random generation. No break follows from it, but unexplained structure in an opaque component is a design-trust red flag outside a compliance mandate.</li>
          <li><sup>c</sup> <strong>Kupyna — High.</strong> Public design, wide-pipe construction with an output transformation (no length-extension), no known practical weakness. Lower ecosystem/tooling maturity than SHA-2/3 is a practical, not a trust, caveat.</li>
          <li><sup>d</sup> <strong>SHA-256 / SHA-3 — High.</strong> Decades (SHA-256) or an open public competition (SHA-3) of scrutiny, fully published design, ubiquitous tooling.</li>
          <li><sup>f</sup> <strong>LSH — High.</strong> Published design from KISA and a named academic team (Kim, Hong, Lee, Kim, Kwon, 2014), a ${gloss('wide-pipe')} construction that folds a 512-bit chaining variable down to 256 bits, and no known practical weakness. <strong>This grade is for the algorithm.</strong> <strong>Tooling caveat, counted separately:</strong> there is no LSH implementation on npm at all — every package named "lsh" is locality-sensitive hashing, an unrelated technique — so this lab implements it from the specification and pins it against both the published <code>"abc"</code> reference digests and Crypto++'s KISA-derived test data. Outside C/C++ and Java the ecosystem is thin. Like Kupyna's and Bash's, a practical caveat about what you can reach for, not a mark against the design.</li>
          <li><sup>e</sup> <strong>Bash — High.</strong> Published design with an academic lineage (Agievich et al., BSU) and a ${gloss('sponge')} construction that inherits the structural argument SHA-3 rests on; no known practical weakness. <strong>This grade is for the algorithm.</strong> <strong>Tooling caveat, counted separately:</strong> the only vetted-looking JS implementation, <code>@li0ard/bash</code>, fails <strong>7 of the 11</strong> vectors in the standard's own Annex A — its sponge wrapper confuses the security level in bits with the digest length in bytes, so it uses the wrong rate, and it XORs each block into the state where the standard overwrites. This lab therefore uses that library's <code>bash-f</code> permutation but its own sponge in <code>src/bash.ts</code>, which reproduces all eleven. Third-party cryptanalysis is also thinner than SHA-2/3's. Like Kupyna's, those are practical caveats about what you can safely reach for — not marks against the design.</li>
        </ul>
        <p class="small muted">Sources: L. Perrin, "Partitions in the S-Box of Streebog and Kuznyechik" (ToSC 2019); FIPS 180-4; FIPS 202; GM/T 0004-2012; DSTU 7564:2014; STB 34.101.77-2020; KS X 3262.</p>
      </details>
    </div>
    <div class="grid-2" style="margin-top: 1rem;">
      <div class="panel">
        <h3>Decision tree</h3>
        <ol class="decision-list">
          <li>I need a hash for general-purpose use → SHA-256 or SHA-3-256.</li>
          <li>I am operating under Chinese Cryptography Law or Chinese PKI → SM3.</li>
          <li>I need Russian GOST R 34.11-2012 compliance → Streebog (with S-box caveat).</li>
          <li>I need Ukrainian DSTU 7564:2014 compliance → Kupyna.</li>
          <li>I need Belarusian STB 34.101.77 compliance → Bash.</li>
          <li>I need Korean KS X 3262 compliance → LSH.</li>
          <li>I am building a new protocol without compliance constraints → SHA-3 or BLAKE3.</li>
        </ol>
      </div>
      <div class="panel">
        <h3>Cross-demo links</h3>
        <ul>
          <li><a href="https://systemslibrarian.github.io/crypto-lab-world-ciphers/" target="_blank" rel="noreferrer">World Ciphers</a></li>
          <li><a href="https://systemslibrarian.github.io/crypto-compare/" target="_blank" rel="noreferrer">Crypto Compare</a></li>
          <li><a href="https://systemslibrarian.github.io/crypto-lab-babel-hash/" target="_blank" rel="noreferrer">Babel Hash</a></li>
        </ul>
      </div>
    </div>
    ${verificationPanel()}
  `;
}

/**
 * Can `setSelectionRange` be called on this element without throwing?
 *
 * Only a <textarea> and a handful of <input> types support a text selection.
 * Calling it on any other type — `number`, `email`, `date`, `range`, `color` —
 * throws `InvalidStateError`, and this page has two number inputs:
 * `#break-length` and `#collision-bits`. `render()` restores focus and the caret
 * after rebuilding `#app`, so before this guard EVERY keystroke in either of
 * those fields threw an uncaught exception out of `render()`. The gate's page-
 * error watcher is what surfaced it; nothing on screen said anything was wrong,
 * which is exactly why it had survived.
 */
function supportsSelection(el: Element | null): boolean {
  if (el instanceof HTMLTextAreaElement) return true;
  if (!(el instanceof HTMLInputElement)) return false;
  return ['text', 'search', 'url', 'tel', 'password'].includes(el.type);
}

/**
 * National-standards panel, the seventh tab. Text only: it draws the pattern
 * this lab's exhibits show (same family, different specification) and follows
 * it into the post-quantum competition China is running now.
 *
 * It is a tab and not a block under the tabs for a measured reason. The page
 * background is two radial washes positioned as percentages of the document,
 * so anything that lengthens EVERY state slides the amber wash down behind the
 * tab bar. Rendered under the tabs, this panel added 3,731 px at 380 px width
 * and took the tab buttons' border from above 3:1 to 2.97:1 against their
 * surround; the WCAG gate caught it. As a tab it is only on the page when
 * selected, and that state is shorter than the Comparison tab already is.
 *
 * Nothing here is computed. Every date, count and quotation is cited in the
 * panel's own Sources line and in the README section of the same name. Note
 * this function returns a template literal, so its comments hold no backtick.
 */
function renderNationalStandardsPanel(): string {
  return `
    <div class="panel standards-panel" id="national-standards">
      <h2 id="national-standards-heading">Exhibit 7 — National standards: same families, separate specifications</h2>
      <p>
        Every national hash in this lab is an iterated hash of a kind you already know from SHA-2 or
        SHA-3. That is the usual shape of a national standard: <strong>the same mathematical family as
        everyone else, with a different construction, different parameters, and domestic control of
        the specification</strong>. It has rarely meant different mathematics.
      </p>

      <h3>The pattern, in China's SM suite</h3>
      <div class="compare-table-wrap" role="region" tabindex="0" aria-label="International and Chinese standards compared by family, scrollable">
        <table class="comparison-table standards-table">
          <caption class="sr-only">For three roles, a widely used international standard, the Chinese national standard, what the two share, and what differs</caption>
          <thead>
            <tr>
              <th scope="col">Role</th>
              <th scope="col">Widely used</th>
              <th scope="col">Chinese national standard</th>
              <th scope="col">Same family</th>
              <th scope="col">What differs</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">Hash</th>
              <td>SHA-256 (FIPS 180-4)</td>
              <td>SM3 (GM/T 0004-2012, GB/T 32905-2016)</td>
              <td>Merkle–Damgård hashes with 512-bit blocks, 64 rounds and a 256-bit digest</td>
              <td>A different message expansion and compression function (Exhibit 1). Both hand out
                their final state, so both are open to length extension (Exhibit 5).</td>
            </tr>
            <tr>
              <th scope="row">Block cipher</th>
              <td>AES (FIPS 197)</td>
              <td>SM4 (GB/T 32907-2016)</td>
              <td>128-bit block ciphers built from S-boxes and linear mixing</td>
              <td>A substitution-permutation network against a 32-round non-balanced Feistel network;
                SM4 takes a 128-bit key only
                (<a href="https://systemslibrarian.github.io/crypto-lab-world-ciphers/">World Ciphers</a>,
                Exhibit 3).</td>
            </tr>
            <tr>
              <th scope="row">Signature</th>
              <td>ECDSA (FIPS 186-5), commonly on NIST P-256</td>
              <td>SM2 (GB/T 32918)</td>
              <td>Elliptic-curve signatures over a prime field</td>
              <td>A different curve and a different signing equation. SM2 hashes with SM3 and binds a
                signer identity into the digest
                (<a href="https://systemslibrarian.github.io/crypto-lab-sm2-forge/">SM2 Forge</a>).
                Neither is implemented in this lab.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p>
        The two entries in each row do not interoperate: a verifier that expects a SHA-256 digest will
        not accept an SM3 digest of the same bytes, which is what Exhibit 1 puts side by side.
        "Different" is a statement about compatibility. It is not evidence about strength in either
        direction.
      </p>

      <h3>The post-quantum continuation</h3>
      <p>
        Quantum computers already exist. A fault-tolerant machine can still be too small or slow
        for Q-Day, when a quantum computer could break a deployed public-key system such as RSA. Hash functions face a
        different risk and can themselves be building blocks for post-quantum signatures.
      </p>
      <p class="standards-status" id="standards-status">
        <strong>Status.</strong> As of November 2026, NGCC is in its first round; the ICCS proposal pages
        list Round 1 candidates only (checked 18 November 2026). Nothing in round one is standardized or
        deployed.
      </p>
      <p>
        China's Institute of Commercial Cryptography Standards (ICCS) is running NGCC
        (Next-generation Commercial Cryptographic Algorithms), an open competition on the NIST model, for
        a new generation of commercial algorithms after the SM suite. It has a hash track of its own.
      </p>
      <ul class="standards-timeline">
        <li><strong>5 February 2025.</strong> ICCS launches NGCC and publishes draft requirements for comment.</li>
        <li><strong>9 October 2025.</strong> Formal calls for public-key and hash proposals.</li>
        <li><strong>30 June 2026.</strong> Submissions close for both calls.</li>
        <li><strong>4 September 2026.</strong> Draft requirements for a block-cipher track are published for comment.</li>
        <li><strong>20 September 2026.</strong> 119 first-round candidates are published: 35 hash
          functions, 34 signature schemes, 41 key-encapsulation mechanisms and 9 key-exchange schemes.</li>
      </ul>
      <p>
        The hash track matters to the other tracks. SM3 has a fixed 256-bit digest and is not an
        extendable-output function. Round-one public-key submissions call hash and XOF helper functions
        supplied by ICCS, which ICCS says "are only used to verify the correctness of implementations
        and preliminarily evaluate performance, without considering security" and "will be replaced with
        new auxiliary functions based on new cryptographic hash algorithms and XOFs" in later rounds.
      </p>
      <p>
        The 84 public-key candidates come from the families other post-quantum efforts use: 43
        lattice-based, 21 code-based, 6 multivariate, 5 isogeny-based, 4 hash-based signatures, 4
        symmetric (VOLE-in-the-head) and 1 other group action. What will differ is the specific
        algorithm. ICCS states that NGCC "will not accept the algorithms that are in or have finished the
        standardization process in international organizations, countries and regions, or related
        variants with insignificant modifications." So an NGCC selection will not be ML-KEM, ML-DSA or
        SLH-DSA and will not interoperate with them, in the same way that SM3 does not interoperate with
        SHA-256.
      </p>
      <p>
        <strong>Stated reasons, and commentary.</strong> ICCS's own wording is that the programme is "in
        response to the threat of quantum computing" and meant to "facilitate the standardization of the
        next-generation commercial cryptographic algorithms." Outside commentary adds its own reading. A
        postquantum.com article on the first round (23 September 2026) describes NGCC as part of a
        "broader push for cryptographic sovereignty", and its author treats 2029 as the earliest plausible
        date for NGCC standards. An earlier article on the same site (April 2026) says the process targets
        finalists around 2029. Both are commentary, not ICCS statements.
      </p>
      <p class="small standards-sources">
        <strong>Sources.</strong>
        Dates of launch, the public-key call and its deadline:
        <a href="https://niccs.org.cn/niccs/Notice/pc/content/content_1975896137741635584.html">ICCS, Call for Proposals for the Next-generation Public-Key Cryptographic Algorithms</a>
        (9 October 2025). The hash call and its deadline:
        <a href="https://www.niccs.org.cn/niccs/Notice/pc/content/content_1975892908773478400.html">ICCS, Call for Proposals for the Next-generation Cryptographic Hash Algorithms</a>
        (9 October 2025). The acceptance rule and the helper-function rule: ICCS, <em>Submission
        Requirements for Public-Key Cryptographic Algorithms</em> (October 2025), §1(5) and §3.4(5),
        attached to the public-key call. The stated purpose: ICCS, <em>Feedback on the Comments
        Received</em> (October 2025), §1, attached to the public-key call. The block-cipher draft, the
        candidate and family counts, and the remark that SM3 is not an XOF: M.-J. O. Saarinen,
        <a href="https://eprint.iacr.org/2026/2266"><em>Chinese NGCC Algorithms: The First Week of AI Cryptanalysis</em></a>
        (ePrint 2026/2266, 29 September 2026), abstract, §1.1, Table 1 and §5. Commentary, each cited
        for its own claim: the sovereignty reading and 2029 as an earliest date for standards,
        <a href="https://postquantum.com/security-pqc/china-ngcc-candidate-flaws/">postquantum.com on the first round</a>
        (23 September 2026); finalists around 2029,
        <a href="https://postquantum.com/post-quantum/pqc-standards-fragmentation-multinationals/">postquantum.com on standards fragmentation</a>
        (23 April 2026, updated 15 July 2026).
      </p>
    </div>
  `;
}

function render(): void {
  const app = document.querySelector<HTMLDivElement>('#app');
  if (!app) {
    throw new Error('Missing #app mount node');
  }

  const activeEl = document.activeElement as HTMLElement | null;
  const focusId = activeEl?.id;
  const flipIndex = activeEl?.dataset.flipIndex;
  const copyKey = activeEl?.dataset.copyKey;
  let cursorStart = 0;
  let cursorEnd = 0;
  const carryCursor = supportsSelection(activeEl);
  if (carryCursor && (activeEl instanceof HTMLTextAreaElement || activeEl instanceof HTMLInputElement)) {
    cursorStart = activeEl.selectionStart ?? 0;
    cursorEnd = activeEl.selectionEnd ?? 0;
  }

  const theme = document.documentElement.getAttribute('data-theme') ?? 'dark';
  const toggleEmoji = theme === 'dark' ? '☀️' : '🌙';
  const toggleLabel = theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';

  const tabs: Array<{ id: TabId; label: string }> = [
    { id: 'sm3', label: 'SM3' },
    { id: 'streebog', label: 'Streebog' },
    { id: 'kupyna', label: 'Kupyna' },
    { id: 'anchors', label: 'Anchors' },
    { id: 'break', label: 'Break it' },
    { id: 'decision', label: 'Comparison' },
    { id: 'standards', label: 'Standards' },
    { id: 'challenge', label: 'Challenge' }
  ];

  // The exhibit strip: numbered 01 to 08, the Challenge last. The number is
  // aria-hidden, so each tab is named by its title alone.
  const tabButtons = tabs.map((t, i) => {
    const active = state.activeTab === t.id;
    return `<button class="tab-button exhibit-strip-item ${active ? 'active' : ''}"
      id="tab-${t.id}"
      role="tab"
      aria-selected="${active}"
      aria-controls="panel-${t.id}"
      tabindex="${active ? '0' : '-1'}"
      data-tab-target="${t.id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${t.label}</button>`;
  }).join('');

  const panels: Record<TabId, string> = {
    sm3: renderSm3Exhibit(),
    streebog: renderStreebogExhibit(),
    kupyna: renderKupynaExhibit(),
    break: renderBreakItExhibit(),
    anchors: renderAnchorsExhibit(),
    decision: renderDecisionExhibit(),
    standards: renderNationalStandardsPanel(),
    // Filled below with the one Challenge element, which render() never draws again.
    challenge: ''
  };

  const panelSections = tabs.map((t) => {
    const active = state.activeTab === t.id;
    // Inactive panels use the native `hidden` attribute, which removes them from
    // both the accessibility tree and the tab order — avoiding the aria-hidden
    // anti-pattern of hiding a subtree that still contains focusable controls.
    return `<section id="panel-${t.id}" class="tab-panel ${active ? 'active' : ''}"
      role="tabpanel" aria-labelledby="tab-${t.id}" ${active ? '' : 'hidden'}>${panels[t.id]}</section>`;
  }).join('');

  app.innerHTML = `
    <main class="app-shell" id="main-content">
      <header class="cl-hero">
        <button class="theme-toggle" id="theme-toggle" aria-label="${toggleLabel}" title="${toggleLabel}">${toggleEmoji}</button>
        <div class="cl-hero-main">
          <h1 class="cl-hero-title">World Hashes</h1>
          <p class="cl-hero-sub">SM3 · Streebog · Kupyna · Bash · LSH · SHA-256 · SHA-3</p>
          <p class="cl-hero-desc">
            Hash the same input with five national standards and the SHA anchors side by side, and measure how many output bits change when you edit the input.
          </p>
          <div class="hero-badges">
            <span class="badge">National Hash Standards</span>
            <span class="badge">SM3 · Streebog · Kupyna · Bash · LSH</span>
            <span class="badge">SHA-256 · SHA-3 Reference</span>
            ${verificationBadge()}
          </div>
        </div>
        <aside class="cl-hero-why" aria-label="Why it matters">
          <span class="cl-hero-why-label">WHY IT MATTERS</span>
          <p class="cl-hero-why-text">
            SHA-256 and SHA-3 dominate globally, yet China, Russia, Ukraine, Belarus, and South Korea mandate their own hashes for regulated systems. Knowing them is what lets you build, audit, or interoperate across sovereign compliance regimes.
          </p>
        </aside>
      </header>
      <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>

      ${renderIntroExhibit()}

      <p class="section-lead small muted">Now compare how seven real standards do it. Each exhibit hashes the same bytes and shows the avalanche effect — a good hash turns a tiny input change into a totally different digest.</p>

      <nav class="tabs exhibit-strip" role="tablist" aria-label="Exhibit tabs">
        ${tabButtons}
      </nav>

      ${panelSections}
    </main>
  `;

  // The Challenge panel is built once, the first time its tab opens. Every render puts
  // that same element back into its freshly drawn tab panel, so a student's program and
  // results survive. This happens before the focus restore below, which can then find a
  // focused control in it. A shared program (#share=...) is read when the panel is built.
  document.getElementById('panel-challenge')?.append(challengeRoot);
  if (state.activeTab === 'challenge' && !challengeMounted) {
    challengeMounted = true;
    mountWorldHashesChallenge(challengeRoot);
  }

  // An HTML textarea start tag discards a leading newline in its literal content.
  // Restore the same values the digest computations used through the DOM property.
  const textInputs = {
    'intro-input': state.intro.input,
    'sm3-input': state.sm3.input,
    'streebog-input': state.streebog.input,
    'kupyna-input': state.kupyna.input,
    'anchors-input': state.anchors.input,
  };
  for (const [id, value] of Object.entries(textInputs)) {
    const input = document.getElementById(id) as HTMLTextAreaElement | null;
    if (input) input.value = value;
  }

  const restored = focusId
    ? document.getElementById(focusId)
    : flipIndex !== undefined
      ? app.querySelector<HTMLButtonElement>(`[data-flip-index="${CSS.escape(flipIndex)}"]`)
      : copyKey !== undefined
        ? app.querySelector<HTMLButtonElement>(`[data-copy-key="${CSS.escape(copyKey)}"]`)
        : null;
  if (restored) {
    restored.focus({ preventScroll: true });
    if (supportsSelection(restored)) {
      (restored as HTMLTextAreaElement | HTMLInputElement).setSelectionRange(cursorStart, cursorEnd);
    }
  }
}

async function copyDigest(copyKey: string, value: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(value);
    state.copyState = { key: copyKey, status: 'copied' };
  } catch {
    state.copyState = { key: copyKey, status: 'error' };
  }
  render();
  window.setTimeout(() => {
    if (state.copyState.key === copyKey) {
      state.copyState = { key: '', status: 'idle' };
      render();
    }
  }, 1200);
}

function wireEvents(): void {
  document.addEventListener('click', (event) => {
    const target = event.target as HTMLElement | null;
    if (!target) {
      return;
    }

    if (target instanceof HTMLButtonElement && target.id === 'theme-toggle') {
      const currentTheme = document.documentElement.getAttribute('data-theme') ?? 'dark';
      const nextTheme = currentTheme === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', nextTheme);
      saveTheme(nextTheme);
      // render() rebuilds the toggle button from the new theme (icon + label),
      // and restores focus to it by id.
      render();
      return;
    }

    const tab = target.closest<HTMLButtonElement>('[data-tab-target]');
    if (tab?.dataset.tabTarget) {
      selectTab(tab.dataset.tabTarget as TabId);
      // A click shows the panel and brings its top to rest just under the sticky
      // top bar (scroll-margin-top on .tab-panel). The arrow keys do not scroll:
      // they keep the focused tab in view.
      document.getElementById(`panel-${tab.dataset.tabTarget}`)?.scrollIntoView?.({ block: 'start' });
      return;
    }

    const flip = target.closest<HTMLButtonElement>('[data-flip-index]');
    if (flip?.dataset.flipIndex) {
      state.sm3.flip = Number.parseInt(flip.dataset.flipIndex, 10);
      render();
      return;
    }

    if (target instanceof HTMLButtonElement && target.id.startsWith('break-run')) {
      const b = state.break;
      // "Wrong length" deliberately guesses one byte short, so the learner can
      // watch the forgery fail for a reason the page then names.
      const guess =
        target.id === 'break-run-wrong'
          ? Math.max(0, encoder.encode(b.secret).length - 1)
          : b.guessedSecretLength;
      if (target.id === 'break-run-resistant') {
        b.resistance = RESISTANT_LINEUP.map((algorithm) =>
          checkResistance(algorithm, b.secret, b.message, b.suffix),
        );
      } else {
        b.guessedSecretLength = guess;
        b.attempt = attemptLengthExtension(b.algorithm, b.secret, b.message, b.suffix, guess);
      }
      render();
      return;
    }

    if (target instanceof HTMLButtonElement && target.id.startsWith('collision-run')) {
      const budget = target.id === 'collision-run-starved' ? 50 : 400_000;
      state.break.collision = findTruncatedCollision(
        state.break.collisionAlgorithm,
        state.break.collisionBits,
        budget,
      );
      render();
      return;
    }

    const copy = target.closest<HTMLButtonElement>('[data-copy-key]');
    if (copy) {
      const key = copy.dataset.copyKey ?? '';
      const value = copy.dataset.copyValue ?? '';
      void copyDigest(key, value);
      return;
    }
  });

  const inputHandlers: Record<string, (value: string) => void> = {
    'intro-input': (v) => { state.intro.input = v; },
    'sm3-input': (v) => { state.sm3.input = v; state.sm3.flip = null; },
    'sm3-mode': (v) => { state.sm3.mode = v as InputMode; },
    'streebog-input': (v) => { state.streebog.input = v; },
    'streebog-mode': (v) => { state.streebog.mode = v as InputMode; },
    'streebog-size': (v) => { state.streebog.size = Number.parseInt(v, 10) as DigestSize; },
    'kupyna-input': (v) => { state.kupyna.input = v; },
    'kupyna-mode': (v) => { state.kupyna.mode = v as InputMode; },
    'kupyna-size': (v) => { state.kupyna.size = Number.parseInt(v, 10) as DigestSize; },
    'anchors-input': (v) => { state.anchors.input = v; },
    'anchors-mode': (v) => { state.anchors.mode = v as InputMode; },
    // Changing any attack input invalidates the previous result: a verdict must
    // never outlive the inputs that produced it.
    'break-algorithm': (v) => { state.break.algorithm = v as ExtendableAlgorithm; state.break.attempt = null; },
    'break-secret': (v) => { state.break.secret = v; state.break.attempt = null; state.break.resistance = null; },
    'break-message': (v) => { state.break.message = v; state.break.attempt = null; state.break.resistance = null; },
    'break-suffix': (v) => { state.break.suffix = v; state.break.attempt = null; state.break.resistance = null; },
    'break-length': (v) => {
      const parsed = Number.parseInt(v, 10);
      state.break.guessedSecretLength = Number.isFinite(parsed) ? Math.min(4096, Math.max(0, parsed)) : 0;
      state.break.attempt = null;
    },
    'collision-algorithm': (v) => { state.break.collisionAlgorithm = v as AlgorithmId; state.break.collision = null; },
    'collision-bits': (v) => {
      const parsed = Number.parseInt(v, 10);
      state.break.collisionBits = Number.isFinite(parsed)
        ? Math.min(MAX_TRUNCATION_BITS, Math.max(MIN_TRUNCATION_BITS, parsed))
        : MIN_TRUNCATION_BITS;
      state.break.collision = null;
    }
  };

  document.addEventListener('input', (event) => {
    const target = event.target as HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement | null;
    const handler = target ? inputHandlers[target.id] : undefined;
    if (!target || !handler) {
      return;
    }
    handler(target.value);
    // Don't rebuild the DOM mid-IME-composition: recreating the textarea cancels
    // composition (e.g. typing Chinese for SM3). `isComposing` is read per-event,
    // so — unlike a persistent flag — it can never get stuck if a composition is
    // abandoned by blurring or switching tabs before it commits.
    if (!(event as InputEvent).isComposing) {
      render();
    }
  });

  // Composition committed — render once to reflect the final character. Not for
  // the Challenge editor: it is not part of this page's state, and a render would
  // move it and end the student's typing.
  document.addEventListener('compositionend', (event) => {
    if (challengeRoot.contains(event.target as Node | null)) return;
    render();
  });

  document.addEventListener('keydown', (event) => {
    const target = event.target as HTMLElement | null;
    if (!target || target.getAttribute('role') !== 'tab') {
      return;
    }

    const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
    const currentIndex = tabs.indexOf(target as HTMLButtonElement);
    if (currentIndex === -1) {
      return;
    }

    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
      nextIndex = (currentIndex + 1) % tabs.length;
    } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
      nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = tabs.length - 1;
    }

    if (nextIndex !== null) {
      event.preventDefault();
      const tabId = tabs[nextIndex].dataset.tabTarget as TabId | undefined;
      if (tabId) {
        selectTab(tabId);
        // render() rebuilds the DOM, so the old tab nodes are detached. Focus the
        // freshly rendered tab by id (selection follows focus, per the ARIA tabs
        // automatic-activation pattern). preventScroll matches render()'s own
        // focus restore so keyboard navigation doesn't jerk the viewport.
        document.getElementById(`tab-${tabId}`)?.focus({ preventScroll: true });
      }
    }
  });
}

/** Open a tab. Opening the Challenge puts #challenge in the address; any other tab takes it out. */
function selectTab(tabId: TabId): void {
  state.activeTab = tabId;
  if (tabId === 'challenge') {
    if (location.hash !== '#challenge') history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
  } else if (['#challenge', '#student-adversary', '#attack-challenge'].includes(location.hash)) {
    history.replaceState(null, '', `${location.pathname}${location.search}`);
  }
  render();
}

/**
 * True when the address asks for the Challenge: #challenge, a shared program (#share=...),
 * or one of the two names that earlier Challenge links in the Crypto Lab catalog used.
 */
function challengeInAddress(): boolean {
  if (location.hash === '#student-adversary' || location.hash === '#attack-challenge') {
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    return true;
  }
  return location.hash === '#challenge' || location.hash.startsWith('#share=');
}

function boot(): void {
  const linked = challengeInAddress();
  if (linked) state.activeTab = 'challenge';
  render();
  wireEvents();
  // A shared program (#share=...) scrolls its panel into view by itself.
  if (linked && location.hash === '#challenge') challengeRoot.scrollIntoView({ block: 'start' });
  window.addEventListener('hashchange', () => {
    if (!challengeInAddress()) return;
    if (state.activeTab !== 'challenge') {
      state.activeTab = 'challenge';
      render();
    }
    challengeRoot.scrollIntoView({ block: 'start' });
  });
}

boot();
