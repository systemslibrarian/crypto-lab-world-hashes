# crypto-lab-world-hashes

## What It Is

World Hashes demonstrates five national cryptographic hash standards — SM3 (China, OSCCA, 2010), Streebog (Russia, FSB, 2012), Kupyna (Ukraine, DSTU 7564:2014, effective 2015), Bash (Belarus, STB 34.101.77, 2016), and LSH (South Korea, developed in 2014, KS X 3262 issued in 2018) — alongside SHA-256 and SHA-3 as reference anchors. Each national hash was developed for cryptographic sovereignty: to reduce dependence on U.S.-designed primitives for government and regulated-industry use. The security model is collision-resistant one-way function: given a hash output, finding the input or a second input with the same hash must be computationally infeasible.

The page opens with a **ground-floor "what is a cryptographic hash?" panel** that defines the four properties — deterministic, fixed-length, one-way, collision-resistant — and demonstrates them live (type anything and watch the digest stay 256 bits while a single extra character scrambles it). Every construction term (Merkle–Damgård, sponge, wide-pipe, S-box, Miyaguchi–Preneel, Keccak-f[1600], length-extension) is glossed inline on hover/focus, and a "Constructions 101" note contrasts block-chaining (SM3, SHA-256, and the wide-pipe variants Streebog and Kupyna) against absorb-and-squeeze (SHA-3 and Bash) so a newcomer can follow the rest.

In the last tab, a **Challenge** asks you to write a birthday search yourself, in Python, in the page. The target is SM3 with its digest cut down to 24 bits, and you compare the number of hashes your search needed with the birthday expectation.

The [DSTU catalog](https://online.budstandart.com/ua/catalog/doc-page?id_doc=66229) records Kupyna's adoption on December 2, 2014 and its effective date of April 1, 2015. The [designers' specification, §3](https://okazymyrov.github.io/assets/attachments/articles/2015/58cb6bac0ab79a40bdf2ca16a5f6f8.pdf) permits byte-aligned outputs from 8 to 512 bits. This lesson implements 256 and 512 bits. [KISA](https://seed.kisa.or.kr/kisa/algorithm/EgovLSHInfo.do) dates LSH's development to 2014. TTA issued TTAK.KO-12.0276 in December 2015, and the [Korean national registry](https://www.kssn.net/search/stddetail.do?itemNo=K001010120989) records KS X 3262 in 2018 and its confirmation in 2023.

## When to Use It

- SM3: Required for Chinese PKI, Chinese TLS (TLCP), and products under Chinese Cryptography Law — pairs with SM2 signatures.
- Streebog-256/512: Required for Russian GOST R 34.11-2012 compliance — pairs with GOST elliptic curve signatures.
- Kupyna: Use the output length specified by the applicable DSTU 7564:2014 profile. The lab offers Kupyna-256 and Kupyna-512.
- Bash-256/384/512: Required for Belarusian STB 34.101.77 compliance.
- LSH-256-224/256: Required for Korean KS X 3262 compliance (the LSH-512 family is out of scope here).
- SHA-256: General-purpose default for all other use cases.
- SHA-3: Preferred for new protocol designs or when sponge security matters.
- Do not use Streebog outside Russian compliance requirements — shared S-box transparency concerns with Kuznyechik apply.
- Do NOT reach for Bash from npm without checking it against STB 34.101.77 Annex A yourself. The package this lab depends on, `@li0ard/bash`, ships a correct `bash-f` permutation wrapped in a sponge that miscomputes the rate; it fails 7 of the standard's 11 hash vectors, and agrees on every message shorter than one block — which is why its own suite is green. This lab therefore implements the sponge in [`src/bash.ts`](src/bash.ts) and pins all eleven vectors.
- Do not use any of these as a MAC without HMAC wrapping — Exhibit 5 forges a `H(secret ‖ message)` tag for SM3 and SHA-256 in front of you, and shows HMAC holding against the same attempt.
- Do NOT treat this as a production crypto library — it is a teaching demo for comparing national hash standards, not a hardened deployment.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-world-hashes](https://systemslibrarian.github.io/crypto-lab-world-hashes/)**

A ground-floor intro panel plus seven exhibits, one per tab, and a Challenge as the last tab. The seventh exhibit is a text-only standards panel:

0. **What is a cryptographic hash?** — compare two messages and count the changed SHA-256 bits. A disclosure explains preimage and collision resistance. [NIST hash function definitions](https://csrc.nist.gov/glossary/term/cryptographic_hash_function)
1. **SM3 (China)** with SHA-256 side-by-side, a labelled **Merkle–Damgård mechanism diagram** (message blocks chaining through a compression function to an exposed final state → length-extension), and a **user-driven avalanche** — select a Unicode code point to replace in text mode, or toggle one bit automatically in a nonempty hex input.
2. **Streebog (Russia)** with S-box controversy documentation and its wide-pipe MD construction glossed.
3. **Kupyna (Ukraine)** with geopolitical context and a **wide-pipe mechanism diagram** (blocks chained through a double-width state, truncated by a final output transformation → no length-extension). Kupyna is a Grøstl-style wide-pipe Merkle–Damgård hash, *not* a sponge.
4. **SHA-256 and SHA-3 as reference anchors** with seven-way simultaneous hashing (SHA-256, SHA-3-256, SM3, Streebog-256, Kupyna-256, Bash-256, LSH-256) and the **sponge mechanism diagram** (absorb into a wide rate/capacity state, squeeze out the digest, capacity never exposed → no length-extension). SHA-3 and **Bash (Belarus)** are the two sponges in the lab; everything else chains blocks.
5. **Break it** — the exhibits above *tell* you that narrow-pipe Merkle–Damgård hashes hand out their final chaining state, and that this exposes length-extension. This one lets you do it, and lets you fail at it:
   - **A real length-extension forgery.** A server authenticates with the naive `tag = H(secret ‖ message)` and publishes only the message and the tag. Given those plus a guess at the secret's *length*, the page appends a suffix of your choosing and produces a tag that matches, byte for byte, what the server computes for the extended message. It works against both SM3 and SHA-256. Guess the length wrong and the forgery visibly fails, and the verdict names why.
   - **Kept honest by a cross-check.** The attack needs a hash it can resume from an arbitrary state, which no library exposes, so [`src/length-extension.ts`](src/length-extension.ts) reimplements the SHA-256 and SM3 compression functions from FIPS 180-4 and GM/T 0004-2012. Those are cross-checked against the audited libraries the rest of the lab uses on every page load and on every test run — the forging routine is handed only the tag, the guessed length and the suffix, so "no secret required" is a fact about its signature rather than a claim in prose.
   - **The same attempt against the constructions that resist it.** SHA-3 and Bash (sponges), Kupyna and LSH (wide-pipe), Streebog (length + checksum finalization) and HMAC-SHA-256 all hold, and the table states for each *why the attack has no entry point at all*, alongside the measured result of the closest analogue an attacker without internal state could compute.
   - **A negative claim, backed by a fixture.** Bash carries **no** length-extension countermeasure — no length encoding, no checksum, no output transformation. Neither does SHA-256, which this same page forges. The table prints `none` in both places and puts the actual difference beside it as a measurement: how many state bits the published digest withholds (SHA-256: **0 of 256** — the digest *is* the chaining state; Bash: **1280 of 1536**). The page states plainly that a green row for Bash means the attack has no entry point, *not* that `H(secret ‖ message)` is a sound MAC. `e2e/claims.spec.ts` drives the page into that all-green state and asserts the limitation is visible in it.
   - **A real birthday collision search.** Truncate any of the eleven digests to 8–32 bits and watch a genuine search find two distinct inputs that agree on that prefix — rechecked, with the full digests shown differing. The measured hash count is compared against √(π/2·2ⁿ). Starve the budget and the verdict refuses to claim anything.
6. **Seven-way comparison table + decision tree**, with the **Trust-level column explicitly labelled editorial opinion** and each grade sourced in an expandable note (e.g. Streebog's caution cites Perrin, IACR ToSC 2019, on the shared S-box).
7. **National standards** (the seventh tab) — text only: why a national standard has usually meant the same mathematical family with a different construction, parameters and specification owner (SM3 beside SHA-256, SM4 beside AES, SM2 beside ECDSA), and how China's NGCC competition, which has a hash track of its own, continues that pattern into post-quantum algorithms. See *National standards panel* below.
8. **Challenge** (the last tab) — write the collision search of exhibit 5 yourself in Python and measure it: find two different inputs whose SM3 digests share their first 24 bits, within 20,000 hashes. See *Challenge* below.

All hash outputs are real — no simulation. Every digest is produced in your browser by [`src/hashes.ts`](src/hashes.ts), the same module the test suite checks. Each exhibit shows a **visual avalanche diff** (changed hex nibbles highlighted, with bit-diffusion percentage against the ideal ~50%) and a live **input byte-length** readout. Nothing is sent to a server — all hashing is local.

## Challenge: Find a Collision on Truncated SM3 in Python

The [Challenge tab](https://systemslibrarian.github.io/crypto-lab-world-hashes/#challenge) lets
students write and run Python in the page. It has one exercise, at intermediate level. The links
`#challenge`, `#student-adversary` and `#attack-challenge` open it, and the panel is built once,
so a program in the editor stays there while you look at other tabs.

| What the program receives | What it must return |
| --- | --- |
| `oracle.info()`: this game's random 8-byte label and its budget of 20,000 hashes. `oracle.hash(inputs)`: for a list of up to 1,000 inputs, the first 24 bits (3 bytes) of each input's SM3 digest | `build_input(oracle) -> tuple[bytes, bytes]`: two different inputs with equal truncated digests |

Python in the page has no SM3, so the game computes every truncated digest with the SM3
function that Exhibit 1 uses, and counts each one. A game is won only when all of these are true:

1. Both inputs start with this game's random label, so a collision from an earlier game does not count.
2. The two inputs are different.
3. Both inputs went through `oracle.hash` in this game. The game counts the hashes that `oracle.hash`
   computes, and only those.
4. The first 24 bits of their SM3 digests are equal.

Every result also states how many hashes the game computed, at which hash the first match came,
and the birthday expectation of √(π/2·2²⁴) ≈ 5,134 hashes. When you win, it also says that the two
full 256-bit digests are still different. The full digest is the version without the truncation: by
the same method, a collision on it would need about 2¹²⁸ hashes. Going over a limit (20,000 hashes,
1,000 inputs in one call, 200 calls, 32 bytes in one input, 8 calls of `oracle.info()`), an
exception, a wrong return type or a timeout stops the run as an error and is never counted as a win.

Predicted results, from theory with all 2²⁴ truncated digests equally likely:

- The worked solution compares each new truncated digest with all earlier ones. It loses only
  when 20,000 hashes hold no match: 1 game in 151,006.
- The control is the same program with one line changed, so that it compares each new truncated
  digest with the first one only. That is a search for a second input that matches one given
  input, and the same budget wins about 1 game in 839.
- The starter hashes two inputs and returns them. It wins 1 game in 16,777,216.

The source for the two costs is [RFC 4270, section 2](https://datatracker.ietf.org/doc/html/rfc4270#section-2): finding
two messages with the same hash value takes 2^(L/2) attempts, and finding a second message for one
given message takes 2^L. The rules of the game are in `src/challenge/sm3-collision.ts`. The digests
come from `src/hashes.ts`, and the truncation and the birthday expectation from
`src/collision-search.ts`, the same code that the Break it tab uses. Python runs in the browser
with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `world-hashes-python-kit.zip`, which plays the same game on
your own computer. It needs Python 3.10 or newer and nothing else. Its SM3 is written in plain
Python and checked against the two examples of GB/T 32905-2016. On your own computer a program can
also compute SM3 without `oracle.hash`. The game does not count those hashes, so the comparison with
the birthday expectation is fair only when every hash goes through `oracle.hash`. The source of the
kit is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- Using a narrow-pipe Merkle–Damgård hash (SM3, SHA-256) directly as a MAC is vulnerable to length-extension; wrap it in HMAC instead. Exhibit 5 runs that forgery live rather than describing it. The others avoid it for different reasons — Streebog through its length/checksum finalization, Kupyna and LSH through a wide state folded down before output, SHA-3 and Bash because a sponge never hands out its state at all — but HMAC remains the portable choice, and length-extension immunity is not on its own MAC security.
- Streebog and Kuznyechik share S-box transparency concerns, so deploying Streebog outside its compliance mandate inherits an unresolved design-trust question.
- Bash's risk today is ecosystem, not design: the npm implementation this lab started from fails 7 of the 11 vectors in the standard's own Annex A, and does so *silently* — it agrees with the standard on anything shorter than one sponge block. A conformance suite that only tests short messages will not catch it. Test against Annex A across a rate boundary before trusting any Bash implementation.
- LSH has the same shape of risk, one step further along: there is no JavaScript implementation of it at all (every npm package named `lsh` is locality-sensitive hashing, an unrelated technique), so this lab transcribes it from the specification. That makes *transcription* the failure mode rather than someone else's bug. [`src/lsh.ts`](src/lsh.ts) therefore separates its vectors by provenance and reports them as two numbers, not one: **independent** digests published by someone other than the implementation it was transcribed from (Korea's algorithm-validation vectors — read from [`RyuaNerin/go-krypto`](https://github.com/RyuaNerin/go-krypto) `lsh256/testcases_{224,256}_test.go` at commit `478a2e9a667e15f6fa42bc4457cf7e2e5798d6b7`, pinned by blob hash in [`src/lsh.ts`](src/lsh.ts) so the citation stays checkable after the repo moves — and the `"abc"` digest from Wikipedia), covering the empty message, exactly one block and past one block for both widths; and **cross-implementation** digests from Crypto++, whose own file header records that Crypto++ generated them. The second kind shows this lab and Crypto++ agree — not that either matches KS X 3262, which this lab has not read.
- Reaching for a national hash outside its regulatory requirement trades SHA-2/SHA-3 scrutiny and tooling for weaker ecosystem support with no security gain.
- Collision and second-preimage resistance are assumptions, not guarantees; truncating a digest or misusing it for password storage (no salt/KDF) undermines the intended security.
- Mismatched variants (e.g. confusing the 256-bit and 512-bit outputs, or differing byte/endianness conventions between standards) break interoperability between implementations.

## National standards panel

*As of November 2026, NGCC is in its first round; the ICCS proposal pages list Round 1 candidates only (checked 18 November 2026). Nothing in round one is standardized or deployed.*

The seventh tab makes one point: national standards have usually meant **the same mathematical families with different constructions, parameters and domestic control of the specification**, not different mathematics. It is text only and implements nothing new.

Three rows carry the classical pattern. SM3 beside SHA-256 restates what Exhibits 1 and 5 demonstrate; SM4 beside AES is demonstrated in [World Ciphers](https://systemslibrarian.github.io/crypto-lab-world-ciphers/). SM2 beside ECDSA on NIST P-256 is text only here; [SM2 Forge](https://systemslibrarian.github.io/crypto-lab-sm2-forge/) implements SM2.

The second half follows the pattern into post-quantum cryptography. NGCC (Next-generation Commercial Cryptographic Algorithms) is an open competition run by China's Institute of Commercial Cryptography Standards (ICCS) on the NIST model, with a hash track alongside its public-key track.

| Statement in the panel | Source |
|---|---|
| ICCS launched NGCC on 5 February 2025 | [ICCS call for public-key proposals](https://niccs.org.cn/niccs/Notice/pc/content/content_1975896137741635584.html), 9 October 2025, first sentence |
| Formal public-key call on 9 October 2025; deadline 24:00 Beijing time, 30 June 2026 | The same page |
| Hash call also on 9 October 2025, with the same deadline | [ICCS call for hash proposals](https://www.niccs.org.cn/niccs/Notice/pc/content/content_1975892908773478400.html), 9 October 2025 |
| Draft block-cipher requirements on 4 September 2026 | M.-J. O. Saarinen, [*Chinese NGCC Algorithms: The First Week of AI Cryptanalysis*](https://eprint.iacr.org/2026/2266) (ePrint 2026/2266, 29 September 2026), §1.1 |
| 119 first-round candidates on 20 September 2026: 35 hash, 34 signature, 41 KEM, 9 key exchange | The same paper, abstract and §1.1 |
| SM3 has a fixed 256-bit digest and is not an extendable-output function | The same paper, §5 |
| Public-key submissions use ICCS-supplied hash and XOF helpers that "are only used to verify the correctness of implementations and preliminarily evaluate performance, without considering security" and "will be replaced with new auxiliary functions based on new cryptographic hash algorithms and XOFs" | ICCS, *Submission Requirements for Public-Key Cryptographic Algorithms* (October 2025), §3.4(5), attached to the call |
| 84 public-key candidates by family: 43 lattice, 21 code, 6 multivariate, 5 isogeny, 4 hash-based signatures, 4 symmetric VOLE-in-the-head, 1 other group action | Saarinen, Table 1 |
| NGCC "will not accept the algorithms that are in or have finished the standardization process in international organizations, countries and regions, or related variants with insignificant modifications" | ICCS, *Submission Requirements*, §1(5) |
| The programme is "in response to the threat of quantum computing" and meant to "facilitate the standardization of the next-generation commercial cryptographic algorithms" | ICCS, *Feedback on the Comments Received on the Draft Submission Requirements and Evaluation Criteria* (October 2025), §1, attached to the call |
| Commentary: NGCC as part of a "broader push for cryptographic sovereignty"; 2029 as that author's earliest plausible date for NGCC standards | [postquantum.com on the first round](https://postquantum.com/security-pqc/china-ngcc-candidate-flaws/) (23 September 2026) |
| Commentary: the process targets finalists around 2029 | [postquantum.com on standards fragmentation](https://postquantum.com/post-quantum/pqc-standards-fragmentation-multinationals/) (23 April 2026, updated 15 July 2026) |

Both commentary rows are labelled as commentary on the page, and neither is an ICCS statement. Each article is cited only for the claim it makes: "finalists around 2029" and "2029 at the earliest for standards" are different claims from different articles. The panel links no other commentary.

What the panel does not claim: that any NGCC candidate is secure or insecure, that a national standard is weaker or stronger for being national, or that ICCS has announced a schedule beyond round one. `src/standards-panel.test.ts` checks that the panel is the seventh tab, carries the dated status line, that the counts it prints add up, and that the panel and this table cite the same outside pages.

It is a tab rather than a block under the tabs for a measured reason. The page background is two radial washes positioned as percentages of the document, so anything that lengthens every state slides the amber wash down behind the tab bar. Rendered under the tabs, the panel added 3,731 px at 380 px width and took the tab buttons' border from above 3:1 to 2.97:1 against their surround; the WCAG gate caught it. As a tab it is on the page only when selected, and `e2e/national-standards.spec.ts` asserts that state is no taller than the Comparison exhibit.

## Real-World Usage

- SM3 underpins Chinese PKI, Chinese TLS (TLCP), and products under Chinese Cryptography Law, paired with SM2 signatures.
- Streebog-256/512 is mandated for Russian GOST R 34.11-2012 compliance, paired with GOST elliptic-curve signatures.
- DSTU 7564:2014 defines the Kupyna family. The applicable profile determines the output length.
- Bash-256/384/512 (STB 34.101.77) is Belarus's national hash, designed at the Research Institute for Applied Problems of Mathematics and Informatics, BSU, and used alongside the belt block cipher (STB 34.101.31) and bign signatures (STB 34.101.45).
- LSH-256-224/256 (KS X 3262) is South Korea's national hash, designed by Kim, Hong, Lee, Kim and Kwon and published by KISA for general-purpose software integrity. This lab implements the 32-bit LSH-256 family only; the 64-bit LSH-512 family is a separate construction and is not included.
- SHA-256 (FIPS 180-4) remains the general-purpose default across the internet, with SHA-3 (FIPS 202) preferred for new sponge-based designs.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-world-hashes
cd crypto-lab-world-hashes
npm install
npm run dev
```

## Verified Correctness

The hero shows a live self-test badge (e.g. `✓ 19/19 selected known-answer checks passed`). On every page load the app recomputes published **known-answer test vectors** and compares them byte-for-byte against published values. Where a vector appears in the algorithm's defining standard the table says so; the `"…lazy dog"` vectors are widely published reference values rather than standard vectors, and each entry carries its own provenance label in [`src/hashes.ts`](src/hashes.ts):

| Algorithm | Reference | Inputs |
| --- | --- | --- |
| SM3 | GM/T 0004-2012 | empty, `"abc"` |
| SHA-256 | FIPS 180-4 / NIST CAVP and published reference values | empty, `"abc"`, fox |
| SHA-512 | FIPS 180-4 | empty, `"abc"` |
| SHA-3-256 | FIPS 202 | empty, `"abc"` |
| SHA-3-512 | FIPS 202 | empty |
| Streebog-256 / -512 | widely published reference digests — GOST R 34.11-2012 / RFC 6986 print only the M1 and M2 examples | empty, fox |
| Kupyna-256 | DSTU 7564:2014 (empty); published reference value (fox) | empty, fox |
| Kupyna-512 | DSTU 7564:2014 | empty |
| Bash-256 | STB 34.101.77 §A.3.1 | empty |
| LSH-256 | Wikipedia "LSH (hash function)" reference digest — KS X 3262 not consulted | `"abc"` |

The same vectors run in CI via [Vitest](https://vitest.dev/) on every push, alongside a happy-dom render test that asserts the UI mounts and reports all vectors passing, and an [axe-core](https://github.com/dequelabs/axe-core) accessibility scan.

```bash
npm test         # known-answer + render + accessibility tests
npm run test:watch
npm run typecheck
```

## Build & Verify

```bash
npm test                          # unit tests and the Python kit tests
npm run build                     # reading-list and publish checks, type check, production build
npm run test:a11y                 # browser and accessibility tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **171 unit tests**, 13 of them for the Challenge. They include the two SM3 examples of
  GB/T 32905-2016.
- **20 tests for the Python kit**, which has its own separate Python version of the game and of SM3.
- **35 browser tests**, 13 of them for the Challenge. They run real Python in the page, and the
  accessibility gate checks the Challenge tab after a finished run and after an error.
- **40 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/sm3-collision.json` holds the digests that the page and the kit must both
reproduce. They were made with the OpenSSL command line, not with this lab's code.

## Accessibility

The lab is built to WCAG 2.1 AA: semantic landmarks and a skip link, the full ARIA tab pattern with arrow/Home/End keyboard navigation, visible focus rings, focus and caret preserved across re-renders, `scope`-annotated data tables, `prefers-reduced-motion` support, and a `<noscript>` fallback. Avalanche highlights carry three independent cues (colour, background, underline) so they never rely on colour alone, and colour contrast meets AA in both themes.

`npm test` runs an automated axe-core scan (WCAG 2 A/AA) against the rendered app in both themes on every push. Layout-dependent colour-contrast is verified separately, since a headless DOM has no rendering engine.

## GitHub Pages Setup

This project is configured for automatic Pages deploy from GitHub Actions.

1. Push this repo to GitHub on the `main` branch.
2. In GitHub: `Settings -> Pages -> Build and deployment`.
3. Set `Source` to `GitHub Actions`.
4. Push to `main` (or run the `Deploy to GitHub Pages` workflow manually).

Manual deploy is also available:

```bash
npm run deploy
```

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Streebog specification.** V. Dolmatov (editor), A. Degtyarev. GOST R 34.11-2012: Hash Function. RFC 6986, 2013. [doi:10.17487/RFC6986](https://doi.org/10.17487/RFC6986). The published GOST R 34.11-2012 hash-function reference.
- **Streebog S-box structure.** Léo Perrin. Partitions in the S-Box of Streebog and Kuznyechik. IACR Transactions on Symmetric Cryptology 2019(1), pp. 302–329, 2019. [doi:10.46586/tosc.v2019.i1.302-329](https://doi.org/10.46586/tosc.v2019.i1.302-329). Finds a third decomposition of the S-box that Streebog shares with Kuznyechik, a strong algebraic structure that the designers never described, and reports no attack built on it; it is the source of the S-box note in Exhibit 2 and of Streebog’s “Use with caution” grade in the comparison table.
- **SHA-256 comparison.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The hash-function standard for the SHA-256 comparison.
- **SHA-3 comparison.** National Institute of Standards and Technology (US). SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions. FIPS 202, 2015. [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202). The hash-function standard for the SHA-3 comparison.
- **Merkle–Damgård construction foundation.** Ivan Bjerre Damgård. A Design Principle for Hash Functions. Advances in Cryptology — CRYPTO ’89, LNCS 435, pp. 416–427, 1990. [doi:10.1007/0-387-34805-0_39](https://doi.org/10.1007/0-387-34805-0_39). Damgård’s original design-principle paper grounds the Merkle–Damgård construction discussed for SM3 and SHA-256 in the construction glossary. It is construction background, not a specification of each national hash algorithm.
- **Attacks on MACs built from hash functions.** Bart Preneel, Paul C. van Oorschot. On the Security of Iterated Message Authentication Codes. IEEE Transactions on Information Theory 45(1), pp. 188–199, 1999. [doi:10.1109/18.746787](https://doi.org/10.1109/18.746787). Examines MACs built directly from unkeyed hash functions, among them the secret-prefix method behind the naive tag = H(secret ‖ message) that Exhibit 5 forges, and gives a forgery attack on every deterministic iterated MAC that needs about 2^(n/2) known message–tag pairs for n bits of internal state.
- **HMAC authentication construction.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, RFC Editor, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The HMAC construction specifies the keyed-hash composition used by the HMAC-SHA-256 comparison. A standalone digest and a message-authentication code have different roles; use each hash standard for the underlying function.
- **Collision search at scale.** Paul C. van Oorschot, Michael J. Wiener. Parallel Collision Search with Application to Hash Functions and Discrete Logarithms. Proceedings of the 2nd ACM Conference on Computer and Communications Security (CCS ’94), pp. 210–218, 1994. [doi:10.1145/191177.191231](https://doi.org/10.1145/191177.191231). Takes collision search by pseudo-random walks, which needs little memory, and spreads it across many processors; its example machine would expect an MD5 collision in 24 days. It is the large-scale form of the birthday search that Exhibit 5 runs on truncated digests and that the Challenge asks you to write.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [World Ciphers](https://systemslibrarian.github.io/crypto-lab-world-ciphers/)
- [Hash Zoo](https://systemslibrarian.github.io/crypto-lab-hash-zoo/)
- [Babel Hash](https://systemslibrarian.github.io/crypto-lab-babel-hash/)
- [MAC Race](https://systemslibrarian.github.io/crypto-lab-mac-race/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)

<!-- END GENERATED RELATED DEMOS -->
