# SHA-256 Preimage Resistance — Research Spec

**Status:** v1, 2026-12-03
**Owner:** T. Grossmann
**Type:** Research programme, not an implementation guarantee
**Companion documents:** `best-known-bounds.md` (WP1 results table, sourced), `IMPLEMENTATION.md` (what is built, what is measured, what the tests caught) and `PROGRESS.md` (running log — read `## Resume here` after any interruption). Code: `sha256.py`, `pow_harness.py`, `bench.py`, `report.py`, `wp4_activity.py`, `wp7_steering.py`, `wp8_joint.py`, `tests/`.

---

## 1. Decision

There is no known preimage attack on SHA-256, and this programme does not pretend otherwise. As of 2026-12-03 the best known attack on the **full 64-round** function is exhaustive search at ~2^256 evaluations. The best known attacks on **step-reduced** SHA-256 reach 47 of 64 rounds (2026/353, EUROCRYPT 2026, first attacks on 46- and 47-step); the best such attack with a cost figure we could verify from the primary abstract is 2^251.7 on 42 rounds (2009/477). That is a saving of about four bits on a shortened function — against a task that needs 67.7 bits shaved off. See `best-known-bounds.md` for the sourced table and `report.py` for the measured work margins. Two of those obstacles are now measured here rather than cited: a one-word message difference reaches fully random state activity in **4 of 64 rounds** (WP4), and no predictor built on the inner hash — from its leading zeros, from any single one of its 256 bits, from a parity of 2 to 4 of them, from a weighted sum trained on all 256, or from consecutive nonces — saves detectable mining work. The largest saving those instruments could have missed is **0.08 bits** — the resolution `wp8_joint.py` prints for itself, two standard errors on the trained screen — against the 67.7 bits the task needs, and planted-lever tests show each scan does find the lever shape it is built to detect. This spec defines a bounded research programme that (a) builds real cryptanalysis tooling, (b) targets publishable intermediate results, and (c) has an explicit kill criterion.

Expected outcome of the full programme: a defensible, independent assessment of SHA-256's preimage margin, plus working tooling and possibly a reduced-round result. Probability of a Bitcoin-relevant break: effectively zero. That is the honest prior and it is written here so no later phase can quietly redefine success.

---

## 2. Problem definition

### 2.1 Formal variants (they are not interchangeable)

| Variant | Given | Find | Generic cost |
|---|---|---|---|
| Preimage | digest `h` | any `m` with `H(m) = h` | 2^n |
| Second preimage | `m` | `m' != m` with `H(m') = H(m)` | 2^n |
| Target preimage | `m`, and a function `f` on message bits | `m'` with `H(m') = H(m)`, `m' = f(m)` | 2^n |
| Collision | — | any `m != m'` with equal digest | 2^(n/2) |

`n = 256` for SHA-256. The 2^(n/2) birthday bound for collisions is the only one that is "cheap", and it is **irrelevant to mining** — mining does not ask for a collision.

### 2.2 What Bitcoin mining actually asks for

Block header = 80 bytes: `version(4) | prevHash(32) | merkleRoot(32) | timestamp(4) | nBits(4) | nonce(4)`.
PoW condition: `SHA256(SHA256(header))`, read as a 256-bit little-endian integer, `< target`.

`target` is derived from `nBits`: `mantissa * 2^(8 * (exponent - 3))`. Expected trials per block equals the current difficulty, i.e. `network_hash_rate * 600s`. At roughly 0.8 ZH/s that is ~2^78-2^79 trials per block — **recompute from live difficulty, do not quote this figure.**

Two consequences that the popular framing gets wrong:

1. **Mining is not a preimage problem.** It is "hit a range", not "hit a fixed digest". An inverting oracle `h -> m` does not produce digests in a chosen interval. To beat mining you need to *steer* the output distribution of SHA-256d, which is strictly harder than inversion.
2. **A solver still needs a search space.** The `nonce` field is 32 bits (< 2^32), far below current difficulty. The real space comes from `extraNonce` in the coinbase, `version` bits, timestamp, and Merkle-tree ordering. Any capability claim must state which space it consumes.

### 2.3 Scope

**In:** SHA-256 (FIPS 180-4), the 64-round compression function, SHA-256d as used by Bitcoin, reduced-round cryptanalysis, solver-based experiments, mining PoW mechanics.
**Out:** SHA-3, SHAKE, KMAC. Broken-implementation findings in signature schemes that merely *use* SHA-256 (tracked separately, see WP6). Collision attacks except where a collision technique extends toward preimage resistance.

---

## 3. Tiers of success

Each tier is independently valuable. A tier is only reached when the verification protocol in section 6 passes.

| Tier | Result | Status today | Honest prior | Effort |
|---|---|---|---|---|
| T0 | Correct reference impl + known-answer tests + throughput baseline | done by WP0 | 100% | days |
| T1 | Independent reproduction of one published reduced-round pseudo-preimage result | not in this repo | high | weeks |
| T2 | Improve a published reduced-round bound by >= 1 round | open | low | months |
| T3 | Full SHA-256 preimage with cost < 2^255 | unknown | negligible | years |
| T4 | Threaten Bitcoin mining (full SHA-256d, range-targeted, sub-brute-force at live difficulty) | none exists | negligible | n/a |

T3 and T4 are the tiers the original question asked about. T2 is the realistic ceiling and is already a real research contribution.

---

## 4. Structural obstacles, per attack family

A research programme must be able to state *why* each family fails, not just that it does. These are the hypotheses each work package has to falsify.

**SHA-256 structure.** Davies-Meyer mode over a 256-bit state (`a..h`, 8 x 32-bit words) and a 512-bit block. Each block runs 64 rounds; each round uses `Ch`, `Maj`, `Sigma0`, `Sigma1`, modular addition, and a word-wise message schedule with `sigma0`, `sigma1` rotation/XOR mixing.

| Family | How it works | Why it stalls at 64 rounds |
|---|---|---|
| Meet-in-the-middle | Split the function, match on an intermediate state | This is the family that actually works on SHA-256, and the progress is slow: 41 steps at 2^253.5 (2009/479), 42 at 2^251.7 (2009/477), 45 by 2026, 46 and 47 in 2026 (2026/353). Seventeen rounds of margin remain and the cost stays in the 2^250s. Needs a cheap 100+ bit intermediate collision space; the 256-bit state diffuses completely within 4 rounds (measured, WP4 — we previously said "roughly 10", which was too generous to the attacker) |
| Differential / equilibrium structures on the compression function | Trace a difference pattern through rounds, solve the nonlinear constraints | `Ch`/`Maj` are nonlinear over addition; the feed-forward XOR in Davies-Meyer destroys the input/output difference relation you need to control |
| Integral / square / division property | Distinguish reduced rounds using bit-activity sets | Best-known distinguishers do not span enough rounds to leave enough free rounds for a preimage; no full-round SHA-256 distinguisher is published. The strongest adjacent result we found is a boomerang distinguisher on **48-step SHA-512** at practical cost 2^51 (2014/945) — a different function, and a distinguisher is not a preimage |
| Algebraic (SAT / SMT / Groebner) | Encode rounds, let a solver find the preimage | Empirically stalls at single-digit round counts for SHA-256 preimages. Not a dead end as *tooling*: SAT/SMT is what produced the 2023-2026 collision records (2024/349, 2026/1080 report open-source SAT/SMT-based search tools), and 2026/1505 shows standard Tseitin encodings of `Ch`/`Maj` hide differential projections from unit propagation, which is a concrete lead for WP3 |
| Fixed-point / near-collision chaining | Chain near-collisions across blocks | Near-collision results on reduced SHA-256 are not composable into a full-function preimage; no known amplification |
| Length extension | Exploit Merkle-Damgard without domain separation | Real and trivially demonstrable, but gives *extension*, not inversion. No effect on mining: the header is one fixed-size block, and SHA-256d defeats it in practice |
| Quantum (Grover) | Quadratic speedup on unstructured search | 2^256 becomes 2^128 with an unbounded oracle-qubit machine. Still infeasible. There is no Shor-style shortcut: that requires hidden abelian group structure, which a compression function does not have |
| Double hashing | — | Bitcoin uses SHA-256(SHA-256(x)); attacks that need control of the input to the final block do not carry across the composition |

**The load-bearing claim to test in WP4:** no known distinguisher on SHA-256 spans enough rounds for a standard MD-mode preimage argument. If that claim is false, the field already has a break. It is not false. That is the whole difficulty of T3.

---

## 5. Work packages

### WP0 — Reference, measurement, calibration
Build a bit-exact SHA-256 from FIPS 180-4 (no library dependency for the object under test), plus known-answer tests against `hashlib` and OpenSSL for empty string, 1 byte, 55/56/64/65 bytes (padding boundaries), and 1 MiB. Benchmark throughput against a reference implementation.

*Validity rule:* never quote throughput from self-written code before cross-checking against a known-speed implementation. Wrong tooling produces wrong research conclusions.
*Exit:* all KATs green, throughput within 10% of reference for at least one configuration.

### WP1 — Literature reconstruction
Pull the primary PDFs, not secondary summaries. Record for each: rounds attacked, preimage vs pseudo-preimage vs collision vs distinguisher, complexity, assumptions, and whether it composes with MD iteration. Build a table of "best known bound per round count".

*Exit:* one table, every number traceable to a page in a PDF, every unverified figure explicitly marked unverified. Round counts quoted from memory or from Wikipedia are not acceptable inputs to WP2+.

**Status 2026-12-03: partially met.** `best-known-bounds.md` is the table, and every figure in it carries a VERIFIED / NOT RETRIEVED / CITED-BY marker. The "page in a PDF" half of the exit criterion is blocked: ePrint serves PDFs behind a Cloudflare challenge (`403` from this machine), so only archive abstracts were readable. Step counts are solid; complexities mostly are not. Residual risk this leaves: a full-text reading could move a published complexity by several bits without changing any abstract, which would change the §1 margin statement and nothing else.

The table also corrects two things this spec previously had soft: the preimage record is **47 of 64 rounds as of EUROCRYPT 2026** (it was 45 for a decade, then moved twice in one year), and 2026 is an unusually active year for SHA-2 collisions — five step-count claims between February and November 2026, with an open priority dispute at 38/39 steps. Collisions remain irrelevant to the mining question; see §2.1.

### WP2 — Bitcoin PoW harness
One-file, runnable, tested harness: header serialization, `nBits` to/from target, difficulty-to-expected-trials, nonce and `extraNonce` search-space construction, midstate handling, and a simulation mode that estimates time-to-block instead of grinding real hashes.

*Exit:* reproduces several historical real block headers and shows their nonce satisfies the target; unit tests on `nBits` edge cases including negative and out-of-range mantissa.

### WP3 — Solver encoder
Encode the SHA-256 compression function in SMT (and optionally SAT via CryptoMiniSat), round by round, with configurable round count and configurable known/unknown message words. Measure the maximum recoverable round count as a function of solver budget and free words.

*Exit:* a curve of rounds-recovered vs wall-clock, with the wall clearly identified. Calibration target: compare against published solver round-recovery numbers for AES and SHA-1 so the wall is attributed to the hash, not to our encoding.

### WP4 — Distinguisher search
Implement integral / division-property propagation for the round function with an MILP or SAT model; search for activity patterns surviving as many rounds as possible. Record best surviving round counts and the specific round where activity saturates all 256 state bits.

*Exit:* measured saturation round count; a written argument for why the standard preimage argument needs more free rounds than are available.

**Status 2026-12-03: exit criterion met on the measurement, not yet on the MILP model.** `wp4_activity.py` measures on `compress` itself (via `trace=True`), not on a copy of it:

| Measurement | Result |
|---|---|
| Rounds for a one-word message difference to reach unbiased state activity (128 of 256 bits) | **4** (round 3 is at 95 bits; rounds 4-64 sit at 128 ± 1) |
| Rounds until all 8 state words carry the difference | **4** |
| Probability the difference is still exactly zero | **0 from round 1 onward** |
| Expanded words touched by a single input word | 42-49 of 64; **every** input word reaches W63 |
| Expanded words depending on all 16 input words | **W31 onward** (W16-W17 need only 4 inputs; minimum fan-in 4) |
| Output difference of two unrelated messages, full 64 rounds | 128.0 bits — nothing left to distinguish |

The written argument follows from those numbers. A differential or integral distinguisher needs a low-weight activity pattern to survive many rounds; here a one-word difference is already indistinguishable from random after 4 of 64 rounds, so any surviving characteristic must absorb ~128 bits of constraint per round it is extended — which is why published step-reduced results buy 5-6 bits of complexity over brute force and stop at 47 rounds. The schedule side gives the same answer: no message word stays local past W31, so there is no uncontrollable-but-free region to exploit in the last 33 rounds. What WP4 has *not* built is the MILP/SAT activity-search model; the numbers above bound what such a model could find, they are not a proof of non-existence. That gap is stated rather than papered over.

### WP7 — Steering search (added after WP2; the experiment that maps directly onto mining)
Mining asks for a digest in a *range*, so a shortcut could be a predictor instead of an inverter. That makes it cheap to test rather than something to argue about: even a one-bit predictor halves the network's work. `wp7_steering.py` tests four candidate predictors, and its own detectors are validated by planting levers in a fake PoW and requiring them to be found (`--self-test`, and `tests/test_wp7_steering.py`).

Measured on 2^20 candidate nonces of a fixed header template:

| Predictor idea | Measured | Noise floor |
|---|---|---|
| Screen on the inner hash's leading zeros, pay the 2nd hash only for the best 1% | **lift −0.009 ± 0.014 bits** | 0 |
| Each of the 256 inner-digest bits as a predictor of the top PoW bit | **max \|z\| 0.48** | 3.33 |
| Leading zeros of consecutive nonces (extrapolate instead of hashing) | **r = −0.0006 ± 0.0014** | 0 |
| Control: is the mining predicate uniform? | chi² 10.5 < 19.68, mean lz 1.002, var 2.02 | — |

Translation: no screening rule built on the inner hash saves more than about 1% of the work, and no single inner bit predicts the target condition. The planted-lever tests prove the scanner reports a 1-bit lever when one exists, so this is a measurement, not an absence of looking.

**Status 2026-12-03: complete for the predictor class tested.** Not tested here: predictors that use many inner bits jointly — that is WP8.

### WP8 — Joint predictors (added after WP7; closes the class WP7 was blind to)
A single bit is not the shape a lever would take. A characteristic's condition is a parity — `bit_a XOR bit_b`, a sum mod 2 of several bits — and a miner's screening rule would be a weighted combination, not one bit. WP7 could not see either. `wp8_joint.py` tests both, in the same currency as WP7.

Measured 2026-12-03 (full run, 3.8 s):

| Joint predictor | Measured | Detection limit at this sample size |
|---|---|---|
| 288 parity masks of weight 2, 3, 4 over the 256 inner bits, 2^16 candidates | **max \|z\| 0.53** (floor 3.37) | a shift of 0.8 points in P(top PoW bit = 1) |
| Screen trained as a weighted sum of all 256 inner bits on one nonce range, evaluated on a **disjoint** range (2^16 fit, 2^17 screened, best 1% kept) | **lift −0.0213 ± 0.0392 bits** | 0.08 bits of work saved |
| Control: largest of the 256 fitted weights | **0.00482**, where pure noise predicts **0.00920** | the fit is provably noise |

The planted levers again make the negatives mean something: a parity lever planted on a mask taken from the scan's own sampler wins at \|z\| 11.1 against 15 distractors, and a graded lever (six inner bits moving P(top = 1) by ±0.12 each) is recovered out-of-sample at **+0.632 ± 0.113 bits**, with the six largest fitted weights landing on exactly the six planted bits. A fake PoW independent of the inner digest sits under the same noise floor as real SHA-256 does.

Limits stated rather than implied: the weight-4 space alone is `math.comb(256, 4)` = 174,792,640 masks, and testing all of them at this resolution costs 1.15e13 parity evaluations while raising the floor to \|z\| 6.2. What no scan covers is a *nonlinear* function of the whole inner digest — that is a search problem, which is WP3, and WP4's 4-round saturation is the reason to expect such a function to have no low-activity skeleton to stand on.

**Status 2026-12-03: complete for the additive and low-weight-parity classes.** Between them, WP7 and WP8 now cover every screening rule that is a function of the inner digest expressible as a single bit, a parity of up to four bits, or a trained weighted sum of all 256 bits. All measure zero, in bits.

### WP5 — Reproduction of a published reduced-round result (T1)
Pick the best-documented reduced-round pseudo-preimage from WP1 and implement its attack from the paper alone, without looking for an existing code release. Success means independent reimplementation reproducing the paper's complexity claim on the reduced-round function.

*Exit:* a reproduction report that states exactly which rounds were attacked and the observed complexity. Failure here is a finding in itself and goes in the report.

### WP6 — Perimeter watch (ongoing)
Track the class of results that *does* keep producing real findings: attacks on constructions around SHA-256 rather than on SHA-256. Known current example: multi-target second-preimage attacks on SHA-256 message hashing in stateful hash-based signatures (HSS/LMS, XMSS), e.g. IACR ePrint 2026/2635. This is the section that will still be producing news in five years.

*Exit:* quarterly refresh, one page.

---

## 6. Verification protocol

No result counts as a break, an improvement, or a measurement until all of these pass:

1. The object under test matches `hashlib` and OpenSSL on the full KAT set, including padding boundaries.
2. Every claimed number is reproducible from a tagged commit with a documented command.
3. Attack claims are verified by an independent verifier written by a different code path: given a claimed preimage, recompute `SHA256(m)` with the standard library and compare. Never trust the attacker's own hash.
4. Any reduced-round claim states the exact round count and does not describe it as "SHA-256".
5. A negative result is a result. "No attack found after 3 months" belongs in the report with the effort and the budget attached.

---

## 7. On "models are solving hard maths now"

Models are strong where a problem has verifiable intermediate steps inside a known solution space: olympiad and proof-assistant work, algebraic manipulation, well-trodden proof strategies. Hash inversion sits differently: the desired object is a *new structural insight* about a specific function that the world's cryptanalysts, plus every major AI lab's benchmarking incentive, have attacked for two decades without producing. There is no corpus of successful SHA-256 preimage papers for a model to generalise from.

Where models genuinely help this programme: WP1 (reconstructing and cross-checking papers), WP3/WP4 (writing solver encoders and MILP models), and the grinding implementation and test work. Where they do not help: supplying the missing idea. Any workflow that claims otherwise should be tested against WP6's verification protocol, which is exactly the discipline that filters out the resulting noise.

---

## 8. Budget and kill criteria

| Package | Effort | Hardware | Notes |
|---|---|---|---|
| WP0, WP2 | days each | laptop | deterministic, low risk |
| WP1 | 1-2 weeks | laptop | pure reading |
| WP3 | 2-4 weeks | laptop + large-RAM box for solver runs | |
| WP4 | 3-6 weeks | optional MILP licence | |
| WP5 | 1-2 months | laptop | highest-value tier reachable |
| WP6 | ongoing | none | |

**Kill criteria.** Stop WP3 if recoverable rounds do not exceed the published calibration baseline. Stop WP4 if activity saturation stays below the round count required by the standard preimage argument. Close T3/T4 permanently if WP4 and WP5 both land and no path to full rounds exists; document the negative result as the deliverable.

---

## Appendix A — SHA-256 constants and mechanics

Round constants: the first 32 bits of the fractional parts of the cube roots of the first 64 primes. Initial state: the first 32 bits of the fractional parts of the square roots of the first 8 primes. These are published, public, and designed for nothing-up-my-sleeve number scrutiny; no weakness in them is known.

## Appendix B — Verified citation trail

The table lives in `best-known-bounds.md`. This appendix records the state of
evidence and its limits. Retrieved 2026-12-03 from `eprint.iacr.org`.

**Constraint on this appendix: abstracts only.** Every `eprint.iacr.org/<id>.pdf`
request returned `403 Forbidden` (Cloudflare managed challenge), from both the
web fetcher and `curl`. Step counts printed in an archive abstract are therefore
VERIFIED; time and memory figures that live only in the PDF body are marked NOT
RETRIEVED. WP1's exit criterion — "every number traceable to a page in a PDF" —
is **not met**, and the reason is access, not effort. It needs PDFs from a
network without the challenge, or the EUROCRYPT/ASIACRYPT proceedings.

Verified from archive abstracts:

- 2009/477 Guo & Matusiewicz — preimage, 42-step SHA-256, 2^251.7 time, 2^12 memory.
- 2009/479 Sasaki, Wang, Aoki — preimage, 41-step SHA-256 (2^253.5), 46-step SHA-512 (2^511.5).
- 2026/353 Guo, Li, Liu, Wang, Zhang — EUROCRYPT 2026. First preimage attacks on 46- and 47-step SHA-256, previous record 45; first on 51-step SHA-512, previous record 50; improved 43/44/45-step SHA-256; full-step MD5. Convertible to free-start collisions via Li-Isobe-Shibutani FSE 2012. Complexities not retrievable.
- 2024/349 Li, Liu, Wang — first practical semi-free-start collision, 39-step SHA-256 (prior 38, EUROCRYPT 2013); first practical free-start collision 40-step SHA-224; practical 28-step and theoretic 31-step SHA-512 collisions.
- 2026/232, 2026/1120, 2026/2867, 2026/2913 — 2026 collision race at 37/38/39 steps on SHA-256. 2026/2867 attributes the first 38-step classical collision to Li et al. at 2^104.3 while 2026/2913 claims the first 38-step collision from the standard IV. **Priority dispute, unresolved — do not cite these as settled, and re-read the PDFs before using any figure.**
- 2026/1080 Li, Liu, Wang, Shi — as of May 2026, practical collisions only 31-step SHA-256 and 29-step SHA-512 for their memory-efficient framework; reports open-source SAT/SMT tooling.
- 2021/292 Hosoyamada & Sasaki — dedicated quantum collisions, 38-step SHA-256 and 39-step SHA-512, improving the classical 31 and 27 known then.
- 2014/945 Yu & Bai — boomerang distinguisher on 48-step SHA-512, practical 2^51.
- 2026/128 Hosoyamada — strengthened Merkle-Damgard (the SHA-256 case) is not classically indifferentiable from a VIL random oracle (length extension) but is publicly indifferentiable.
- 2026/1505 Feng & Gao — conditional-affine redundant clauses for SHA-256 differential SAT; shows standard Tseitin encodings of `Ch`/`Maj` hide conditioned differential projections from Boolean constraint propagation. Direct input to WP3.
- 2026/2635 Strenzke — multi-target second-preimage herding on HSS/LMS and XMSS message hashing. Attacks the construction, not SHA-256.
- 2022/1061 Perlner, Kelsey, Cooper — breaks Category Five SPHINCS+ with SHA-256 via its distinct-function multi-target second-preimage assumption. Construction-level again.

Still UNVERIFIED and deliberately not used anywhere upstream: SHA-1 collision and
chosen-prefix figures, SHA-0, the pre-2026 pseudo-preimage ladder on SHA-256, and
the solver round-recovery baselines on SHA-1 and AES needed to calibrate WP3.

Checked negatives, same date and same archive: no full-round SHA-256 preimage,
no full-round SHA-256 distinguisher, no full-round SHA-256 second preimage in the
search results. Exact queries and the stemming pitfalls of this search engine are
listed at the end of `best-known-bounds.md`.

## Appendix C — Why a break would not mint coins

Bitcoin's supply cap is enforced by consensus rules, not by hashing. A hash break collapses proof-of-work as an economic sybil defence; the response is a coordinated hard fork to a different PoW primitive. Whoever held such a break would gain the ability to rewrite and reorganise chains they outpace, not to raise the block subsidy. Any spec that promises "create bitcoins" via a hash break is promising a consensus-fork event, not money.
