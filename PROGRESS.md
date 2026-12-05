# Progress log — SHA-256 preimage programme

Append to the top of the log. Newest entry first. If you stop me and come back,
read `## Resume here` and run the command in it. Nothing else needs re-explaining.

## Resume here

```
cd /Users/tobiasgrossmann/REPO/sec
python3 -m unittest discover -s tests -t .      # 256 tests, 7 skipped — must be green first (~4 min)
python3 report.py                               # current capability margin
python3 wp10_freebits.py                        # freedom vs work in bits, and the field scan (~2 min)
python3 wp4_diff.py                             # differential bounds + profile, rounds 1-4 (~4.5 min)
python3 wp4_diff.py --quick                     # rounds 1-2, 200 samples, 3 s rows (~35 s)
python3 wp3_solver.py                           # the solver report (~3 min)
python3 wp9_header_fairness.py                  # the header-fairness report (~45 s)
SEC_LIVE_TESTS=1 python3 -m unittest tests.test_wp10_freebits   # live block sizes and pace (~2 s)
```

**Working on:** nothing mid-edit. WP4's second exit criterion is closed (see the 2026-12-05
entry): `wp4_diff.py` has a runnable report, the bounds are measured, and the instrument that
produces them is cross-checked against exhaustive enumeration. Everything is green:
**256 tests, 7 skipped (6 live, 1 wp9 slow), OK in 229 s**.

**Next action, in order of what it buys:**
1. **Finish WP1.** The ePrint PDFs are reachable through the Wayback `id_` route (commands in
   `IMPLEMENTATION.md` §Gaps); 2009/479, 2009/477 and 2026/353 are extracted. Cross-check each
   extraction against its archive abstract before quoting, then fill the 46/47-step and MD5
   complexities in `best-known-bounds.md` and retire the NOT RETRIEVED rows.
2. **WP5.** Reproduce a published reduced-round preimage result with the same encoder — the only
   experiment here that can produce a *positive* result at all. `github.com/desert-oasis/dual-sync-MITM`
   and `github.com/Zhang-SDU/AutoSHA2Collision` are still uninspected; if either contains a
   working 24-round attack it is worth a real look before I spend more on my own instrumentation.
3. **WP6.** Re-run the ePrint perimeter watcher (last run 2026-12-04) and resolve the
   38-vs-39-step collision-record line.
4. **If WP4 is ever pushed further:** the model is sound and the tooling works, but the bound is
   *word* activity for a pinned difference, and rounds 1-16 have no schedule constraints, so it
   says nothing about 64-round SHA-256. The interesting next step is a search that chooses the
   difference itself rather than having it passed in as `delta_words`, and a probability objective
   instead of a bit count — the second is a modelling problem, not a solver-budget problem.
**Blocker: none.** `eprint.iacr.org/*.pdf` still returns 403 directly; the archive route works.

## What has been measured, in one place

The margin is measured, not asserted. Best honest laptop rate 2.61e6 SHA-256d/s;
live network 2^79 trials per block; a Bitcoin-relevant shortcut must shave **67.7
bits**. What this repo has actually found: 4 rounds to full state activity, zero
probability of a zero difference surviving round 1, five predictor classes all
measuring zero, no per-header advantage worth more than **0.0605 bits**, and a
verified SHA-256→CNF encoder (467,037 clauses at 64 rounds) whose search stops
between 12 and 16 rounds. WP10 adds the two sides of the ledger: a miner may present
**2^108.93** distinct headers (nonce 32 + extraNonce convention 64 + timestamp window
12.93) while the target demands **2^79.04** trials — 29.89 bits of spare choice — and
across all three free fields, 196,608 real hashes, nothing beats chance by more than
the **0.35 bits** that design could have seen. The live chain says the extraNonce width
is set by pool software, not by the block: 15 blocks with 575–4,952 bytes of unused
coinbase headroom, at 8. The full table is in `IMPLEMENTATION.md`; the claim line is
`python3 report.py`.

## What "until you find a solution" means here

You asked me to work until I find a solution. I will keep working, but the log has
checkpoints and kill criteria rather than a finish line, for one reason: a preimage
attack that beats the ~2^79 work a Bitcoin block costs is not a thing that exists
for me to find by persisting. The best effort the whole field has produced shaves
about four bits off 2^256, and it only does that on 47 of 64 rounds. Measuring the
margin is the deliverable; finding the break is not on the schedule, and if it were
found it would be a world event, not a session outcome.

So "stop me from time to time" works fine. Every entry below states what is true
now, what I was about to do, and the command that reproduces it. Work in progress
is never left only in my head.

## Log

### 2026-12-05 (latest) — WP4: the report exists, and enumeration says the instrument tells the truth

**What is true now.** `wp4_diff.py` (495 lines, runnable) + `tests/test_wp4_diff.py`
(21 tests, **none gated**, 121 s). Offline suite **256 tests, 7 skipped (6 live, 1 wp9 slow),
OK in 229 s** — measured twice, 229.2 s and 229.0 s. `python3 wp4_diff.py` is 275 s; `--quick`
is 35 s. The `SEC_SLOW_TESTS` gate this file used to have is gone: its last remaining test costs
29 s and a check nobody remembers to switch on is a check that does not run.

`bracket()` replaced `main()`'s linear scan: sample for an achieved value *A*, prove the cheap
limits upward from 0, then probe downward from *A*−1. Satisfiability is monotone in the limit, so
the first out-of-budget probe ends that round and the answer stays a range. A SAT row found while
scanning upward is folded into *A* before the probes start, otherwise the probe phase asks a
question the scan has already answered.

Measured full run (difference pinned to message word 0; scan rows 10 s, probes 30 s):

| rounds | proven | achieved | exact | clauses | solver s | last row asked |
|---|---|---|---|---|---|---|
| 1 | >= 3 | 3 (2 state + 1 word) | **yes** | 17,712 | 1.3 | 3 [SAT, 4 conflicts] |
| 2 | >= 5 | 7 (6 + 1) | no | 30,740 | 41.2 | 6 [out of budget, 512 conflicts] |
| 3 | >= 7 | 13 (12 + 1) | no | 43,637 | 41.2 | 12 [out of budget, 375 conflicts] |
| 4 | >= 9 | 21 (20 + 1) | no | 56,945 | 42.5 | 20 [out of budget, 269 conflicts] |

The same run for two other pinned differences, which is the part that matters for how these
numbers get quoted:

| pinned difference | r1 | r2 | r3 | r4 |
|---|---|---|---|---|
| word 0 = 1 — proven / achieved | >=3 / 3 exact | >=5 / 7 | >=7 / 13 | >=9 / 21 |
| word 0 = 2^31 — proven / achieved | >=3 / 3 exact | **>=1** / 7 | **>=1** / 13 | **>=1** / 21 |
| word 15 = 1 — proven / achieved | >=0 / 0 exact | >=0 / 0 exact | >=0 / 0 exact | >=0 / 0 exact |

**Proof cost is a property of which bit differs.** The sign-bit shape has the same achieved
values as bit 0 and proves nothing past limit 0 at 10 s per row, while bit 0 proves 2r+1. Quoting
"the bound at four rounds" without saying which difference was pinned would be misleading, so the
report prints all three.

Profile, best of 1000 sampled pairs, achieved and never a bound: word 0 = 1 and word 0 = 2^31 give
3, 7, 21, 53, 117, 257, 545 at rounds 1, 2, 4, 8, 16, 32, 64 against a maximum of 9r
(9, 18, 36, 72, 144, 288, 576); word 15 = 1 gives 0, 0, 0, 0, 3, 137, 425 — invisible until the
message word is finally read at round 16.

**The strongest test in the repo now.** `minimise(pins=...)` pins unit clauses on message bits, so
"over all 2^512 pairs" becomes a domain `compress` can walk. Over **65,536 enumerated pairs** the
solver's minimum *and its entire UNSAT prefix* match the enumeration at one round and at two, and
over **512 pairs** at three rounds — for the bit-0 difference and for the sign-bit difference whose
proofs are the hard ones. `test_the_pins_apply_to_the_bits_they_claim` guards the assumption all of
those rest on: literal indices from one build replay as the same bits in the next build.

**Two of my own cardinality defects, restored and measured** (both previously described from
memory, which was wrong — see `IMPLEMENTATION.md` bugs 22 and 23):
- Denying column `limit+2` instead of `limit+1` admits k+1. Enumeration at n=4, limit=2: 4 of 16
  assignments wrong, exactly the ones with three literals true. On the model it cost more than
  correctness: the one-round question, settled exactly by the fixed encoder (UNSAT, UNSAT, SAT ⇒
  minimum 3), degraded to "proven >= 2, achieved 3, not exact", and the two-round question spent
  **286 s** with fourteen consecutive out-of-budget rows, ending in a witness at limit 18 and no
  bound at all.
- Dropping the `[-lits[i], ...]` antecedent makes every non-empty assignment satisfy the counter.
  Enumeration at n=4: 7 of 16 wrong. On the model it reported **>= 9 at one round and >= 18 at
  two** — the maximum the model can express — in 1.8 s and 6.7 s, where the truth is 3 and 7. The
  scan only stopped because `limit >= n` takes the vacuous branch, and the "witness" was a pair
  found with no cardinality constraint at all.

One defect gave the strongest-looking answer fast, the other made the same encoder unable to close
an answer it had closed exactly. I have both numbers only because I restored each one and ran it.

**Cost lesson.** Two of the new tests called `minimise` without `k_stop`; the scan walks up to the
sampled minimum and every level *above* the proven floor is a search, not a proof, so it spends its
whole 60 s for nothing. 48 rows across rounds 1–4, not finished after 36 minutes, stopped. With row
caps they cost 68 s together and run in the default suite.

Interpretation left open on purpose: achieved values fit `r(r+1)+1` for r = 1..4 (3, 7, 13, 21) and
stop fitting at round 8 (53 measured, 73 predicted) — a low-round pattern, not a law. And at rounds
>= 2 the solver found **no** witness within budget, so `achieved` there is the sampler's alone.
This is word activity for a pinned difference over rounds that carry no schedule constraints; it is
not differential probability and it says nothing about 64 rounds.

### 2026-12-04 — WP4: an exact differential activity search, and what it costs

**What is true now.** `wp4_diff.py` + `tests/test_wp4_diff.py` (13 tests, 2 of them gated behind
`SEC_SLOW_TESTS=1`). Offline suite **248 tests, 9 skipped, OK, 131 s**. The model is two full
circuits of `round_loop` sharing one `Circuit`, with execution B's message pinned as *polarities*
of A's variables — zero gates — plus one activity flag per state word per round boundary and one
per round word. Each flag is implied by that word's differing bits and forced by nothing, so a
UNSAT at limit k is a statement about pairs rather than about my encoding, and every SAT answer is
recounted by `verify()` from `sha256.compress(..., trace=True)`.

Measured, with the difference pinned to "message word 0 differs by 1"; activity = differing state
words at round boundaries + differing round words, each witness recounted:

| rounds | proven UNSAT through | lower bound | achieved | limits not settled | 10 s-per-row scan |
|---|---|---|---|---|---|
| 1 | 0, 1, 2 | 3 | 3 — exactly (2 state, 1 word) | none | 1.3 s, exact |
| 2 | 0..4 | 5 | 7 (witness at limit 18; 200 sampled pairs reach 7 too) | 5..17 | 137 s |
| 3 | 0..6 | 7 | 13 (witness at limit 27) | 7..26 | 207 s |

Diffusion profile — best of 200 sampled pairs, an achieved value and never a proof; three shapes x
200 samples over rounds 1..64 costs 0.2 s, one full trace covering every prefix: word 0 = 1 and
word 0 = 2^31 give identical columns 1:3, 2:7, 4:21, 8:53, 16:117, 32:257, 64:545 against a maximum
of 9r; word 15 = 1 is invisible through round 15 and first shows activity 3 at round 16 — the same
"two state words plus one round word" shape round 1 shows for word 0. Two independent code paths
(the solver's recount and the sampler) agree on 7 at two rounds and 13 at three.

**Instrument, not cryptanalysis.** Two defects in my own sequential cardinality counter, both found
by enumerating every assignment of 4..8 literals for every limit: the chain denied columns
`1..limit` instead of column `limit + 1` (so "at most k" behaved as "at most k-1", and limit 0 was
vacuous), and the conjunctive antecedent was written with two literals instead of three while the
bare single-literal implication was emitted for every column rather than only column 1. Together
those let one active flag chain into the denied column, and the one-round model came back UNSAT at
every limit below 9. A third defect was in the test, not the module: the reference pair was built
by flipping *every* message word while the model pinned a one-word difference, so recount and
reference disagreed about the round-word count at two rounds (1 versus 2). None of these numbers
moves the margin; they are the check that the instrument reads what it claims to read.

**What was in flight when I stopped.** `profile()` is written and smoke-tested. `bracket()` —
sample an achieved value A, prove the cheap low limits, then ask the one expensive question "is
anything below A?" — is designed but not written. `main()` still calls `minimise()` at 45 s per row
for up to 8 rounds, i.e. hours, so `python3 wp4_diff.py` has deliberately never been run.
`minimise()` gained `pins=` (unit clauses on message bits) for the restricted-domain exhaustive
cross-check, which is also not written.

**Open items, each with the check that closes it.**
1. `bracket()` + a rewritten `main()`: must print, in minutes, the three rows above as
   *proven lower bound* / *achieved* plus the profile table. Check: `python3 wp4_diff.py --quick`.
2. Restricted-domain exhaustive cross-check test: pin all but ~6 message bits, enumerate the
   space, assert the solver's minimum equals it. This is the strongest cheap soundness test the
   module can have, and the reason `pins=` exists.
3. One run of `SEC_SLOW_TESTS=1 python3 -m unittest tests.test_wp4_diff -v` — it has not executed
   since its assertions were rewritten (the old version asserted the recount equals the limit even
   on rows where the scan had given up, which is wrong at rounds 2 and 3 and would have failed).
4. WP4's section in `IMPLEMENTATION.md`, including the two numbered bugs for the cardinality
   encoding and the measured word-15 delay (invisible through round 15, first activity 3 at 16).
5. Then WP1's cross-checks, then WP5.

*(Items 1–4 all closed on 2026-12-05; see the entry above. Left as written, because this is the
list of what was open when the session was stopped, and that is the point of keeping it.)*

### 2026-12-04 (later) — WP10: freedom is plentiful, work is the wall

**What is true now.** `wp10_freebits.py` (482 lines) + 27 tests (2 live-gated), all green; the
offline suite is **235 tests, 7 skipped**. The question WP10 answers is the one the brief assumes:
that the scarce thing is the header space. It is not.

- **The ledger.** freedom_bits = log2 of the distinct headers a miner may legally present (tries);
  work_bits = log2 of the trials the target demands (rate x seconds, the wall). At the newest
  fixture: freedom **108.93** (nonce 32 + extraNonce convention 64 + timestamp window 12.93)
  against work **79.04** — a surplus of **29.89 bits**, 76.93 at genesis. Extra freedom multiplies
  tries and never divides trials; only structure in a free field could convert one into the other.
- **The statistic, with an exact null.** `depth = -log2(h / 2^256)` is exactly Exp(rate ln2), so
  the best-of-k null is closed form: `E[max_k] = H_k/ln2`, `sd = sqrt(sum 1/i^2)/ln2`. Design
  floor `3 sd(k)/sqrt(batches)`: 0.35 bits at 256x256, 0.69 at 64x64.
- **Planted first, then trusted.** Shifts of 0.5 / 2.0 / 10.0 bits recovered within 6 sigma of
  nominal; cherry-picking after hashing (deepest 512 of a 65,536-real-hash pool) z **+6.86**; a
  header with 4 unmixed tail rounds z **−12.06** at 64x64 against its full-round control −1.49;
  blank control **0 fires in 100**. Only then was the negative read.
- **The scan is flat.** 256x256 on height 978631, 65,536 real SHA-256d per field: nonce z **+1.33**,
  merkle_root **−0.89**, timestamp **+2.09** — all inside a 0.35-bit floor, i.e. no field is worth
  more than 0.35 of the 67.7 bits a shortcut needs.
- **Live check of the free-field widths.** 15 blocks near the tip: serialized
  **1,549,747–1,808,432 B**, weight **3,980,190–3,997,700 WU**, coinbase headroom **575–4,952 B**.
  The extraNonce convention (8 bytes) binds ~70x before the block does.

**Four findings that are about the instrument, and they are the valuable part.**
1. *Finite pools are honest about their size.* The timestamp field has 7,800 members; scanning it
   65,536 times is 7,800 observations. Using the scan count inflated mean_z from **+1.41 to +4.08**.
2. *A maximum statistic's displacement is a function of k.* The same 4-round lever reads −12.06 at
   64x64 and +5.35 at 256x256 — above its null there, under threshold. Design size belongs to the
   claim; a scan and its control must share one.
3. *Sign matters.* The shallow-round lever fires **negative**: its best-of-64 sits **2.78 bits
   under** the null, because an unmixed family has no lucky members. Structure, wrong shape for a
   shortcut. `verdict()` reads `|z| >= 6` so the scan cannot be directionally deaf.
4. *A limit remembered in the wrong unit fails nobody until a live test touches it.* The
   extraNonce headroom had been computed from a 1,000,000-byte *serialized* ceiling; every one of
   the 15 real blocks is above that figure, because 1,000,000 is the witness-stripped *base* size
   and the binding limit is 4,000,000 WU (a coinbase byte costs 4). The constant had survived
   several offline-green runs.

Also fixed: two `assertAlmostEqual(..., places=n)` assertions on quantities of order 1e12 and 2e17.
`places` is absolute, so they were comparing the last few ulps of a float; the suite was green one
run and red the next. Both are relative (log2) now.

**What WP10 does not close.** Three fields, one design size, 2^32 of a 2^108.93 space. The
merkle_root family is a hash of a counter standing in for a coinbase rewrite, version bits counted
at 0, height-dependent fields not enumerated. Flat there is not flat everywhere.

**I was about to:** nothing — the WP10 write-up (IMPLEMENTATION.md §WP10, bugs 16–21) landed with
the code. Next, in the order of what it buys, is WP1's cross-check, then the minimum-activity
search over the round function (WP4's missing model, and `sat.py` + `sha256_cnf.py` already exist),
then WP5 — the only experiment here that could produce a positive result.

**Reproduce:**

```
python3 -m unittest discover -s tests -t .            # 235 tests, 7 skipped
python3 wp10_freebits.py                              # the three tables above (~2 min)
SEC_LIVE_TESTS=1 python3 -m unittest tests.test_wp10_freebits   # the block-size figures (~2 s)
```

### 2026-12-04 — WP3 solver built; WP9 header fairness; the guess is not a lottery at shallow depth

Two new instruments and two new libraries, 96 new tests, suite at **208 tests, 5 skipped,
OK** (4 live, 1 slow).

**WP3 — the compression function as SAT.** `sat.py` (368 lines) is a CDCL solver written for
this repo: 1-UIP learning, non-chronological backjump, assumptions, DIMACS in/out. No
installs, so no MiniSat and no CryptoMiniSat. `sha256_cnf.py` (272 lines) bit-blasts the
round function, the message schedule and mod-2^32 addition into **467,037 clauses / 134,244
variables** for 64 rounds — about 5,600 clauses per round, both pinned as tests. The encoder
is checked before any negative is trusted: solve a known digest at rounds 1–8 and re-verify
every solution with `sha256.compress`; at 64 rounds, where no solve is possible, fix the
block and read the digest off the model by unit propagation at rounds 1, 2, 7, 16, 31, 64 and
compare with `hashlib`. The PoW condition is nearly free — 8 leading zeros is 8 unit clauses.

The first measured fact is about depth, not difficulty: **below round 4 the byte that holds
PoW bit 255 is a constant** (`0xc4`, `0xa5`, `0x98` at rounds 1–3) for every block on earth,
and a message word reaches it from round **word index + 4**. Since the nonce is word 3 of the
header's second block, *no nonce can move the PoW condition before round 7*. Any solver
instance asking for leading zeros below round 4 is UNSAT for arithmetic reasons, and that is
a test, not a footnote.

Then the honest part. A search instance for the mining shape is handed **all 512 message
bits free**, strictly more freedom than mining gives, and compared against a nonce-only guess
at the same wall-clock:

```
  7 rounds  8 zeros   search ~0.81M compression-equivalents, 0 conflicts   guess median 171
  8 rounds 12 zeros   search ~0.92M                                       guess median 49,201
 12 rounds 16 zeros   search ~1.14M, found 18 zeros, verified
 16 rounds  8 zeros   out of budget after 0 conflicts, 20.1 s   (90,759 clauses)
```

Below the wall the search wins comfortably and with **zero conflicts** — unit propagation plus
the 8 PoW clauses decides it — and then at 16 rounds it stops dead. The escalation run
locates the wall between 12 and 16 rounds at a 30 s budget, and it is not a hardness result:
the same 16-round row solved in 28.11 s in one run and did not finish in 30.03 s in the next.
That boundary is a property of this Python CDCL and this laptop, and the report says so in
the row itself. "SAT (verified)", "UNSAT" and "out of budget" are three words in the
formatter and three tests, because collapsing the last two is how a slow machine gets
reported as a proof.

**The layout of the guess, which is the finding I did not expect.** The guess rows above
divide by a mean, and a mean is only "typical" if the wins are independent. They are not, at
shallow depth. Measured over 16,384 nonces at j = 8 leading zeros, against a null derived in
the module and validated on a simulated fair lottery first (predicted longest losing run
49.5, measured median 49.0; first win 5.5 vs 5.0):

```
   7 rounds  density 0.00391 = exactly 2^-8, identical for every header
            win pattern repeats every 256 nonces; longest losing run 255 = 0.22x fair
   8 rounds  density 0.00409, no period below 1,024, 93 distinct win spacings
            longest losing run 5,294 = 4.58x fair (worst 8,253); first win 2,248 vs 177 fair
  16 rounds  density 0.00390; longest losing run 1,093 = 0.95x fair; first win 204 vs 177
```

Three regimes. Round 7 is an **exact lattice** — the predicate is periodic in the nonce, so
the wait is bounded by 255 and "guess a nonce" is not even the right description. Round 8 is
**structured and aperiodic**: no period, and losing runs 4.6x what a fair draw produces.
Round 16 is **fair**, within sampling noise. Density is 2^-j at all three: this is diffusion,
not bias — nothing to exploit, but it means a shallow-round measurement of "cost per
solution" is describing a shape, not a rate. Consequence in the numbers I quote: at 8 rounds
over 64 trials the mean nonce count is 505 while the median is 50 (j=3) and 723 vs 92 (j=4),
against a fair 2^j of 8 and 16. The reports print median next to mean.

**WP9 — do all headers have the same odds?** A miner who could pick lucky headers would not
need a preimage attack, just a bias. 24 templates (inner-digest and 24 real block headers
with fresh Merkle roots), 2,048 nonces each, one χ² statistic over the template-to-template
spread at j = 1, 2, 3. Critical values derived from the incomplete gamma (35.2 at df 23),
and the null under a real spread derived too, `E[Q] = df·(1 + n·s²/p̄(1−p̄))`, because that is
what makes a fire falsifiable. Resolution first, from planted spreads: relative spread 0.01
fires 9.0% of the time, 0.03 fires 53.5%, 0.10 fires 100%; the floor is 0.028.

Result: **flat at every depth mining uses.** Inner 16/32/64 rounds all Q ≤ 26.6 against 35.2
critical. One row fired — real headers at j=1, Q 44.1, p 0.005 — and with 15 rows at α=0.05
the expected number of false fires is 0.75, P(at least one) = 0.537, so the row was rerun at
4x the nonces, twice (same templates, and fresh Merkle roots): Q 23.8 and 22.5, both flat.
It was noise. What header choice is worth, at most: **0.0605 bits**, the largest 95% upper
bound anywhere at mining depth. Against the 67.7 bits a Bitcoin-relevant shortcut needs,
that leaves 67.6 still to find. The 8-round rows do fire hard (rates 0.0000 to 0.3340, Q
1,091) and that is expected: at 8 rounds a 2,048-nonce window is shorter than the clusters
WP3 measured, so it samples one cluster rather than a rate — and no header a node accepts is
ever compressed for only 8 rounds.

**WP1, unblocked.** ePrint PDFs are still 403 directly, but they come through Wayback: ask
`archive.org/wayback/available` for the snapshot timestamp, then fetch
`web/<ts>id_/https://eprint.iacr.org/<id>.pdf`. Text of 2009/479, 2009/477 and 2026/353 is
extracted with a stdlib Flate reader. It is **not quoted anywhere yet** — the extractor has
to be validated against each paper's own abstract first, so the 46/47-step complexities stay
NOT RETRIEVED for one more session. That is the next action above.

Four more bugs, all in instruments or expectations, all in `IMPLEMENTATION.md`
§"What the tests caught" (12–15): an expectation that a clustered lottery has a geometric
mean; a planted control that planted a different pattern than its name claimed, because
Python evaluates `list and list` to the second list, so it would have passed whatever the
code did; two report tables that contradicted each other because neither printed its own
budget; and four "PDFs" that were one cached HTML error page, caught because the extractor
found no text in them.

### 2026-12-03 (later) — WP4, WP7, WP8 measured; five predictor classes, all zero

Following the instruction to experiment rather than cite: three new instruments,
each one answering a question in the currency the claim is denominated in — bits of
mining work saved. All three had to prove they can fire before their negatives
counted.

`wp4_activity.py` (WP4, 18 tests) — `sha256.compress` now takes `trace=True` and
returns the state after every round; the tests assert the trace equals the plain
`compress`, so these numbers describe the function the block fixtures validate.
One message word XORed with a random nonzero delta, 1024 samples, random incoming
state. Unbiased activity is 128 of 256 bits:

```
round      1     2     3     4     8    16    32    64
mean bits  32.1  64.2  96.1 128.1 128.1 127.8 127.9 127.8
words       2.0   4.0   6.0   8.0   8.0   8.0   8.0   8.0
P(zero diff) 0.0000 at every round, including round 1
```

Saturation is 2 state words and 32 bits per round, complete at round 4 — not the
"roughly 10 rounds" §4 of the spec guessed. And it is tied to schedule entry, not
to spreading: perturbing word 7 saturates at round 11, word 15 at round 19, both
exactly first-use + 4. So picking a late input word only delays your own start; it
cannot dodge diffusion. Schedule closure, exact: one input word reaches 42-49 of
the 64 schedule words and always reaches W63; W31, W47 and W63 depend on all 16
input words.

`wp7_steering.py` (WP7) — mining asks for a digest *below a target*, so a predictor
is enough, and one reliably-predicted bit halves the whole network's work. Control:
leading-zero histogram matches geometric, chi² 10.5 against 19.68 critical. Three
levers over 2^17-2^20 candidates: screening on inner-hash leading zeros lifts work
saved **−0.0088 ± 0.0139 bits**; all 256 inner-digest bits as predictors of the top
PoW bit give max |z| **0.48** against a noise floor of 3.33; lag-1 autocorrelation
of leading zeros across consecutive nonces **−0.00064 ± 0.00138**.

`wp8_joint.py` (WP8, 13 tests) — WP7 tested one bit at a time, and a real
characteristic's condition is not a bit, it is a parity. So: 288 parity masks of
weight 2, 3 and 4 over the 256 inner bits at 2^16 candidates → max |z| **0.53**
(floor 3.37). And the strongest predictor that is a weighted sum of all 256 inner
bits, weights fitted on one nonce range and used to screen a *disjoint* range →
lift **−0.0213 ± 0.0392 bits**. The line worth keeping: the largest weight the fit
could find is 0.00482, while pure noise predicts the maximum over 256 bits at
0.00920 — the fit is provably noise, and that came out of the instrument.

Every negative above is backed by a planted lever, because a detector that never
fires is indistinguishable from one that cannot fire: a planted bit lever at
|z| 15.9, a planted screening lever at +6.634 ± 0.158 bits, a planted
characteristic-shaped parity lever recovered at |z| 11.1 *on exactly the planted
pair* against 15 distractors, and a planted graded lever recovered out-of-sample at
+0.632 ± 0.113 bits with the six largest fitted weights landing on exactly the six
planted bits.

Resolution stated, not buried: at 2^16 candidates this scan cannot see a parity
lever shifting P(top PoW bit = 1) by less than 0.8 points, or an additive lever
worth less than 0.078 bits. The weight-4 space alone is 174,792,640 masks; testing
all of them costs 1.15e13 parity evaluations and raises the floor to |z| 6.2. What
no scan covers is a nonlinear function of the whole inner digest — that is a search
problem, which is why WP3 is next.

Eleven bugs found and fixed in code that looked correct, three of them in my
expectations rather than in the code (an endianness convention assumed, an
instrument pointed at PoW bit 248 instead of 255, a binomial coefficient typed from
memory: I had C(256,4) = 271,586,800, `math.comb` says 174,792,640). All listed in
`IMPLEMENTATION.md` §"What the tests caught".

Test count: 108 offline, 4 live (`SEC_LIVE_TESTS=1`) — 112 total, OK.

### 2026-12-03 — WP0, WP0b, WP1, WP2 done; WP4 starting

Built and green:
- `sha256.py` — SHA-256 from FIPS 180-4, constants derived not transcribed,
  reduced-round and midstate support. 22 tests.
- `pow_harness.py` — header wire format, nBits/target, difficulty, nonce search,
  PoW rate measurement. 28 tests.
- `tests/fixtures/blocks.jsonl` — 5 real block headers (heights 0, 800000, 900000,
  978630, 978631). Our own SHA-256d of block 800000's raw header reproduces the
  hash the chain recorded. This is the test that would catch an implementation that
  is wrong but self-consistent.
- `report.py`, `bench.py` — every number fetched or measured at runtime; the bench
  refuses to print if the timing rig looks contended.

Measured (2026-12-03, arm64 Darwin, CPython 3.15.2):
- best laptop PoW rate 2.61e6 SHA-256d/s → 1 ms ≈ 2^11.4 hashes
- live network 2^79 trials/block → **67.7 bits** would have to be shaved
- best published reduced-round shortcut: **4.3 bits** (2009/477, 42 of 64 rounds)

WP1 findings, from ePrint abstracts:
- no published preimage/collision/distinguisher on full 64-round SHA-256
- step-reduced preimage record moved in 2026: **47 of 64 rounds** (2026/353,
  EUROCRYPT 2026); it sat at 45 for a decade
- collision side is racing at 37/38/39 steps with an unresolved priority dispute;
  irrelevant to preimages and to mining
- useful WP3 leads: 2026/1505 (Tseitin encodings of `Ch`/`Maj` hide conditioned
  differential projections from unit propagation), 2024/349 and 2026/1080
  (working SAT/SMT search tools for SHA-2)

Documents: `sha256-preimage-research-spec.md` (v1, patched with the 2026 numbers),
`best-known-bounds.md` (WP1, every figure marked VERIFIED / NOT RETRIEVED /
CITED-BY), `IMPLEMENTATION.md` (code, measurements, and the eight bugs the tests
caught).

Test count: 61 offline, 4 live (`SEC_LIVE_TESTS=1`).
