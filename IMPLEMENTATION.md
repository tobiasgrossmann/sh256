# Implementation notes — WP0, WP0b, WP1, WP2, WP3, WP4, WP7, WP8, WP9, WP10

Companion to `sha256-preimage-research-spec.md`. Records what is built, what the
tests actually guarantee, what was measured, and what the tests caught.
Measured on 2026-12-03 and 2026-12-04, arm64 Darwin, CPython 3.15.2, single thread.

## Running it

```
python3 -m unittest discover -s tests -t .        # 256 tests, 7 skipped (6 live, 1 slow)
SEC_LIVE_TESTS=1 python3 -m unittest tests.test_live_chain   # 4 tests, real network
SEC_LIVE_TESTS=1 python3 -m unittest tests.test_wp10_freebits  # 2 tests: live block sizes, live pace
SEC_SLOW=1 python3 -m unittest tests.test_wp9_header_fairness  # + the 4x-nonce re-test
python3 bench.py                                  # throughput, with rig self-check
python3 report.py                                 # live difficulty vs this laptop
python3 report.py --offline                       # same, from the newest fixture
python3 wp3_solver.py                             # reachability, grids, layout, escalation (~3 min)
python3 wp3_solver.py --quick                     # shallow grid, 2 s search rows
python3 wp3_solver.py --verify                    # encoder against compress, rounds 1-8
python3 wp3_solver.py --mine                      # search vs guess at mining depth
python3 wp3_solver.py --escalate                  # where this solver stops, by round count
python3 wp3_solver.py --self-test                 # planted levers must be detected
python3 wp4_activity.py                           # diffusion + schedule closure (~20 s)
python3 wp4_activity.py --quick                   # 128 samples instead of 1024
python3 wp4_diff.py                               # differential activity search: bounds + profile (~4.5 min)
python3 wp4_diff.py --quick                       # rounds 1-2, 200 samples (~35 s)
python3 wp7_steering.py                           # predictor scan, ~2 s
python3 wp7_steering.py --self-test               # plants known levers, must detect them
python3 wp8_joint.py                              # joint (parity / trained) predictors, ~4 s
python3 wp8_joint.py --quick                      # 2^12 candidates
python3 wp8_joint.py --self-test                  # plants a parity lever and a graded lever
python3 wp9_header_fairness.py                    # do all headers have the same odds (~45 s)
python3 wp10_freebits.py                          # freedom vs work in bits, and the field scan (~2 min)
```

No installs, no third-party packages. `unittest` only. The SAT solver and the
CNF encoder in the three rows below were written for this repo; nothing is
downloaded and nothing is installed to run them.

| File | Lines | What it is |
|---|---|---|
| `sha256.py` | 170 | SHA-256 from FIPS 180-4. Reduced-round support, midstate export, per-round trace. The object under test. |
| `pow_harness.py` | 243 | Block header wire format, nBits/target math, difficulty, nonce search, PoW rate measurement. |
| `bench.py` | 61 | Throughput vs `hashlib`, refuses to print numbers from a contended machine. |
| `report.py` | 127 | The claim, checked against live difficulty and this machine's best honest rate. |
| `best-known-bounds.md` | 176 | WP1. Best known attacks, every figure marked VERIFIED / NOT RETRIEVED / CITED-BY. |
| `sat.py` | 368 | CDCL SAT solver from scratch: 1-UIP learning, backjumping, assumptions, DIMACS. No watched literals, no VSIDS. |
| `sha256_cnf.py` | 272 | SHA-256 as CNF: round function, schedule, ripple-carry adders, PoW-bit constraints, `require_leading_zeros`. |
| `wp3_solver.py` | 603 | WP3. Reachability of the PoW byte, search-vs-guess grids, the layout of the winning nonces, escalation. |
| `wp4_activity.py` | 281 | WP4. How fast a one-word message difference fills the state, and how far each input word reaches through the schedule. |
| `wp4_diff.py` | 495 | WP4's second criterion. Two executions of the encoder tied by a pinned difference, an at-most-k counter on the activity flags, and a search that separates what it proved from what it merely achieved. |
| `wp7_steering.py` | 367 | WP7. Does anything predict a block header's own PoW value? Four predictor tests plus planted-lever self-tests. |
| `wp8_joint.py` | 353 | WP8. Joint predictors: low-weight parities of the inner digest, and a screen trained on one nonce range and tested on another. |
| `wp9_header_fairness.py` | 457 | WP9. Do all headers have the same mining odds? χ² cluster test with derived critical values and planted detection rates. |
| `wp10_freebits.py` | 482 | WP10. How many headers a miner may present versus how many trials the target demands, and whether any of that freedom carries structure. |

## What the tests actually guarantee

There are two kinds of test here and the distinction is the point.

**Internal consistency** — our SHA-256 against `hashlib`, our midstate path
against our full path, nBits round-trips, wire offsets. Necessary. Not
sufficient: an implementation can be wrong in a way that is perfectly
self-consistent.

**External ground truth** — `tests/test_chain_fixtures.py` and
`tests/test_live_chain.py`. These are the only tests that can catch
self-consistent wrongness. They assert that our own from-scratch SHA-256d of a
real block's raw 80-byte header, byte-reversed, equals the hash the Bitcoin
chain actually recorded:

```
block 800000  header (80 bytes, fetched) -> 00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054   MATCH
```

Five fixtures: heights 0, 800000, 900000, and an adjacent tip pair 978630/978631
so the parent-link assertion has teeth. They are checked in as data so the suite
verifies without a network. If our implementation had any silent bug in padding,
schedule, constants or byte order, this fails — a real block header is a
known-answer test that nobody wrote for us.

The live tests additionally assert that the harness's own target/difficulty math
reproduces reality:

```
difficulty 1.451e+14, hashrate 9.649e+20 H/s  ->  implied block time 646 s against a 600 s target
```

That is the harness and the endpoint agreeing within 8%, with no hand-tuning. It
is also a drift alarm: if a mempool.space field changes meaning, the plausibility
guards (difficulty between 2^40 and 2^60, hashrate above 1e20, implied block time
within 25% of 600 s) fail loudly instead of reporting a number that looks fine.

## Measured, 2026-12-03

Rig self-check first, per the spec's validity rule: `hashlib` measured
3,353 MB/s, above the 20 MB/s floor below which `bench.py` refuses to print
anything.

```
own impl, 80-byte message        0.44 MB/s        (1,452x slower than hashlib)
own impl, 1 MiB                  0.64 MB/s        (4,839x slower)
own impl, single compression     11,996 compressions/s
own impl, PoW naive              3,250 SHA-256d/s
own impl, PoW midstate path      4,843 SHA-256d/s  (1.49x — matches the 3->2 compression saving)
hashlib PoW attempts             2,613,946 /s      <- best honest laptop rate
```

Against live difficulty:

```
expected trials per block   6.232e+23   (79.0 bits)
solo time to a block        7.55e+09 years
work in 1 ms                2,614 hashes  (11.4 bits)
required speedup            2.38e+20x     (67.7 bits shaved off double SHA-256)
full brute force at 2^256   would need    245 bits shaved
```

The midstate speedup landing at 1.49x rather than the theoretical 1.50x is the
expected Python overhead, and it is the check that the midstate path is doing
what it claims: if the code were still hashing the full 80 bytes on both paths,
the ratio would be 1.00.

The claim is checked against the fastest software available on this machine
(`hashlib`, SHA-NI), not against the teaching implementation. Checking a
capability claim against your own slow code would be the easiest way to make it
look impossible without proving anything.

## WP4 — diffusion, measured on the object the tests validate

The spec's §4 said activity fills the state in "roughly 10 rounds". That was
written from intuition. It is now measured, on `compress` itself: `sha256.py`
takes `trace=True` and returns the state after every round, and
`tests/test_wp4_activity.py` asserts `final == compress(...)` and
`final == state + history[-1]` (through the feed-forward add) at rounds
1, 2, 7, 16, 32, 63, 64. WP4's numbers therefore describe the function the
known-answer tests validate, not a copy of it.

One 32-bit message word XORed with a random nonzero delta, 1024 samples,
random incoming state. Unbiased activity is 128 of 256 bits:

```
round      1     2     3     4     8    16    32    64
mean bits  32.1  64.2  96.1 128.1 128.1 127.8 127.9 127.8
words       2.0   4.0   6.0   8.0   8.0   8.0   8.0   8.0
P(zero diff) 0.0000 at every round, including round 1
```

Fill rate is 2 state words and 32 bits per round, saturating at round 4. The
delay is tied to when a word first enters the schedule, not to how it spreads:
perturbing word 7 (first used at round 7) saturates at round 11, word 15 at
round 19 — both exactly first-use + 4. That relation is the reason a
characteristic cannot dodge diffusion by picking a late word; it only delays
its own start.

Schedule closure, exact, no sampling:

```
one input word reaches 42-49 of the 64 schedule words, and always reaches W63
fan-in:  W16 -> 4 of 16 inputs        W20 -> 10 of 16
         W31, W47, W63 -> all 16 inputs
```

Full-round avalanche between two unrelated messages: 128.2 of 256 output bits,
and 128.16 already at round 4.

What this buys, stated narrowly: any surviving differential or near-collision
characteristic must absorb roughly 128 bits of activity constraint per round
after round 4, and no input word can be excluded from the last schedule word.
What it does not buy: this is an upper bound on what a search could find, not a
proof that none exists.

### The search those numbers were waiting for (WP4's second exit criterion)

The numbers above measure what a difference *does*. The second criterion asks what the
*least* active pair can do, which is the question a characteristic has to answer: is there any
input difference, over *r* rounds, that keeps more than *k* words idle — and can a machine
rule one out? `wp4_diff.py` is that model, and `python3 wp4_diff.py` (275 s, `--quick` 35 s)
is the instrument.

**Two executions in one `Circuit`, not one linearised copy.** Execution B's message bits are
polarities of A's under `delta_words`, so a pinned difference costs zero gates, and both
executions run the full encoder (`sha256_cnf.round_loop`). Paying twice is the honest option
because the schedule's `W_i = W_{i-16} + sigma0(W_{i-15}) + W_{i-7} + sigma1(W_{i-2})` sums
with modular addition, so the XOR difference of `W_i` is *not* the XOR of the operand
differences. That is measured, not assumed: on 200 random pairs the linearised prediction was
wrong for more than 90% of them, and `test_schedule_differences_do_not_linearise` asserts it —
if the prediction ever started holding, the cheap model would be the right one and that test
would say so.

**Activity is counted by flags with a one-way tie.** `_active_flag` adds only
`(-lit ∨ flag)`: a differing word forces its flag, and nothing else can. The solver may
over-count a pair and can never under-count one, which is what turns "UNSAT at limit *k*" into
"every pair in this model has activity > *k*". Every SAT answer is then recounted: `verify()`
reads both messages out of the model, runs `sha256.compress(..., trace=True)` on them, and
counts the difference itself. Bugs 22 and 23 both live in the cardinality constraint that goes
with those flags, and the recount is what keeps them out of the table.

**`bracket()` spends the budget where proofs are.** Sample for an achieved value *A*, prove the
cheap limits upward, then probe downward from *A*−1 with the real budget. Satisfiability is
monotone in the limit — a pair under *k* is also under *k*+1 — so the first out-of-budget probe
ends the search: every level below it is harder, and paying for them buys the same wall again.

```
delta: word 0 = 1                    delta: word 0 = 2^31
 rounds  proven  achieved  exact      rounds  proven  achieved  exact
       1   >= 3          3      yes         1   >= 3          3      yes
       2   >= 5          7      no          2   >= 1          7      no
       3   >= 7         13      no          3   >= 1         13      no
       4   >= 9         21      no          4   >= 1         21      no

delta: word 15 = 1                   sampling profile, best of 1000 pairs (achieved, never a bound)
 rounds  proven  achieved  exact      shape        1     2     4     8    16    32    64
       1   >= 0          0      yes   word 0=1     3     7    21    53   117   257   545
       2   >= 0          0      yes   word 0=2^31  3     7    21    53   117   257   545
       3   >= 0          0      yes   word 15=1    0     0     0     0     3   137   425
       4   >= 0          0      yes   max possible  9    18    36    72   144   288   576
```

Three things in it matter more than the bounds:

- **The one-round row was closed on paper before it ran.** Only `a` and `e` read the round
  word, the other six words are copies of an IV that is identical in both executions, and
  adding an identical `t2` to two different `t1` values keeps them different — so activity is
  exactly 2 state words plus 1 round word for *every* pair. The three UNSAT rows beneath it are
  the machine agreeing with a derivation it could not have influenced, which is the point of
  the row.
- **The model proves that it does not invent activity.** Word 15 first enters the computation
  at round 16, so its difference is worth zero at rounds 1–4, and the search reports zero at
  all four depths — proven, not merely unmeasured.
- **Proof cost is a property of the bit position, not of the answer.** `word 0 = 2^31` has the
  same achieved activity as `word 0 = 1` at every depth, and the solver proves nothing at all
  about it past limit 0: the first proof, at limit 1, does not finish in 10 s where its
  bit-0 twin finishes in well under a second. A table of bounds that quoted only the
  bit-0 shape would overstate what this solver can establish.

What the bounds *mean* is narrower than the table looks. They bound **word** activity — how
many of the 8 state words at each boundary, and how many round words, differ — not bit
activity and not differential probability, which is what a distinguisher actually consumes.
Rounds 1–16 carry no schedule constraints at all, so a bound there is a statement about the
round function with free round words; from round 17 the schedule is what makes the question
hard. The gap between `proven >= 2r+1` and `achieved r(r+1)+1` widens with *r* — 7 levels at
four rounds — and it is not a longer-run problem: at three rounds the scan proved limits 0..6
and the first probe, at limit 12, ran out of budget in 30 s, so the seven levels between are
simply unknown. At 2 rounds and deeper the solver produced **no witness at all**, so
`achieved` there is the sampler's alone — which is why that column is labelled achieved and
the profile says *never a bound*.

The achieved values fit `r(r+1)+1` exactly for *r* = 1..4 (two new state words per boundary),
and stop fitting at round 8: 53 measured against 73 predicted. A low-round pattern, not a law.

**Cross-checked against enumeration.** `minimise(pins=...)` fixes all but a few message bits,
shrinking "over all 2**512 pairs" to a domain `compress` can walk one by one. Over 65,536
pairs the solver's minimum *and its whole UNSAT prefix* match the enumeration at one round and
at two — and at three rounds over 512 pairs, for the sign-bit difference too, whose proofs are
the harder ones. All of them run in the default suite; the three-round case costs 29 s and is
not hidden behind an environment variable, because a check nobody remembers to run is a check
that does not run. `test_the_pins_apply_to_the_bits_they_claim` guards the assumption all of
them rest on, that a pin built in one model means the same bit in the next model built.

The row cap is what makes any of this runnable. An exact search costs what is *below* the
minimum — UNSAT proofs, seconds each — and nothing above it: a level above the minimum is SAT
and answers fast **if the solver can find the pair**, which at two rounds and deeper it cannot.
`minimise` without `k_stop` walks up to the sampled minimum, so each extra level spends its
whole budget for no answer. Two tests were written that way and had to be stopped after 36
minutes; capped, the whole `tests/test_wp4_diff.py` is 21 tests in 121 s.

## WP7 — does anything predict a block header's own PoW value?

Mining does not ask for a preimage, it asks for a digest below a target, so a
predictor is enough: one reliably-predicted bit of the PoW value halves the
whole network's work. That makes the question measurable in the currency the
user's claim is denominated in — bits of work saved. All four predictors are
plausible from the outside; all four measure zero. Measurements are SHA-256d
over a synthetic 80-byte template in which only the nonce varies, at 2^17–2^20
candidates:

```
control   leading-zero histogram vs geometric, chi2 10.5 (critical 19.68) -> uniform
          mean lz 1.0020 (expected 0.9995), variance 2.015 (expected ~2)
lever 1   screen on inner-hash leading zeros, keep the best 1% of 2^20
          lift -0.0088 +- 0.0139 bits
lever 2   all 256 inner-digest bits as predictors of the top PoW bit
          max |z| 0.48 over 256 tests; noise floor 3.33
lever 3   lag-1 autocorrelation of lz across consecutive nonces
          -0.00064 +- 0.00138
```

The negatives only mean something because the instruments are shown firing.
`--self-test` plants levers into a fake PoW function and `tests/test_wp7_steering.py`
asserts they are caught:

```
planted bit lever    max |z| 15.9 at inner byte 0, bit 0   (floor 3.3)
planted screening    top-1% lift +6.634 +- 0.158 bits
planted lz-copy      detected by lever 1, not by lever 2, as designed
```

A detector that never fires is indistinguishable from one that cannot fire, so
the planted-lever tests are the load-bearing part of this module.

`wp7_steering.py` uses `hashlib` deliberately: 2^20 double hashes through the
teaching implementation is minutes, and `tests/test_sha256.py` plus the block
fixtures already prove both compute the same function.

## WP8 — joint predictors: the class WP7 was blind to

WP7 tested one inner-digest bit at a time. A real lever would not be one bit: a
characteristic's condition is a parity — `bit_a XOR bit_b`, a sum mod 2 of several. So
`wp8_joint.py` tests the joint class, in the same currency.

1. **Low-weight parity scan.** For masks of weight 2, 3 and 4 over the 256 inner bits
   (sampled: the space is far too big to enumerate), is `P(top PoW bit = 1 | parity = 1)`
   different from the base rate? Parity over a sparse mask costs one 256-entry table
   lookup per touched byte, so 288 masks over 2^16 candidates run in seconds.
2. **Trained additive screen.** Weights fitted on one nonce range (`P(top=1|bit=1) -
   base` per bit), then used to screen a *disjoint* range, keeping the 1% least likely to
   have the top bit set. This is the strongest predictor that is a weighted sum of all 256
   inner bits — every screening rule of that form, with its weights chosen by the data
   rather than by me. Fitting uses 32 per-byte histograms instead of 256 per-bit tests, so
   the fit costs seconds.

Measured, 2026-12-03 (full run, 3.8 s):

```
parity scan   288 masks of weight 2/3/4 over 65,536 candidates, base rate 0.5006
              max |z| 0.53          noise floor 3.37
              worst mask: bits [11, 78, 151, 152], p=0.50648 on n=32,507
additive      fitted 65,536 nonces, screened 131,072 disjoint nonces, kept 1,310
              lift -0.0213 +- 0.0392 bits of work saved
              largest fitted weight 0.00482; null predicts the max over 256 bits at
              0.00920 (per-bit standard error 0.00276) -> the fit is pure noise
```

The last line is the part worth reading: the biggest weight the fit could find is
*smaller* than what pure noise would typically produce. That is an independent check that
the model is not being handed a signal, and it came out of the instrument, not out of an
argument.

Calibration and planted levers, `--self-test` plus
`tests/test_wp8_joint.py` (13 tests):

```
planted parity lever (top bit = parity of an inner pair, chosen from the scan's own
                       sampler so it is inside the candidate set):
              max |z| 11.1, won on exactly the planted pair, against 15 distractors
planted additive lever (six inner bits move P(top=1) by +-0.12 each):
              out-of-sample lift +0.632 +- 0.113 bits, and the six largest fitted
              weights land on exactly the six planted bits
null control  a fake PoW independent of the inner digest sits under the same floor
```

Honest limits, printed by the module itself rather than buried: at 2^16 candidates this
scan cannot see a parity lever that shifts `P(top PoW bit = 1)` by less than 0.8 points,
or an additive lever worth less than 0.08 bits. The weight-4 space alone is
`math.comb(256, 4) = 174,792,640` masks; testing all of them at this resolution raises the
floor to |z| 6.2 and costs 1.15e13 parity evaluations. What no scan covers is a nonlinear
function of the whole inner digest — that is a search problem, which is WP3.

## WP3 — the compression function as SAT, and what a search actually costs

Three files. `sat.py` is a CDCL solver written from scratch: 1-UIP clause learning,
non-chronological backjump, assumptions, unit-propagation-only mode, DIMACS in and out.
`sha256_cnf.py` is the bit-blasting — round function, message schedule, mod 2^32 addition
as ripple carry, and a constraint over the PoW bits in the order a node reads them.
`wp3_solver.py` holds the instances, the guess baseline, and the report.

**The model gets checked before any negative is believed.** `verify_encoder` solves for a
known digest at 1–8 rounds and re-checks every solution with `sha256.compress`, a different
code path (`tests/test_sha256_cnf.py`, 21 tests). At 64 rounds no solve is possible, so the
check there is unit propagation: fix the block, propagate, read the digest off the literals,
compare against `hashlib` at rounds 1, 2, 7, 16, 31 and 64. `tests/test_sat.py` (25 tests)
does the equivalent for the solver itself, on hand-built clauses and DIMACS round-trips.

Size, pinned as tests so a silent encoder change fails instead of surfacing in six months:
the 64-round model over the standard IV is **467,037 clauses / 134,244 variables**, about
5,600 clauses per round. A non-constant input state costs more gates than the IV's zero
bits — 467,353 clauses for one synthetic state, measured — which is why the mining rows
below carry a few dozen clauses more than the pinned figure. The PoW condition is almost
free: 8 leading zeros is 8 unit clauses.

### Which depth, and which message word, can carry a zero

Measured on the byte that holds PoW bit 255 (the high byte of the last chaining word,
little-endian read): at rounds 1–3 it is a *constant* — `0xc4`, `0xa5`, `0x98` — for every
block on earth. From round 4 the byte moves, and word `W` of the block is among its inputs
from round `W+4`:

```
   1 rounds   byte: constant 0xc4                    moved by none
   3 rounds   byte: constant 0x98                    moved by none
   4 rounds   byte: 0x05, 0x1e, 0x24, 0x97           moved by W0
   7 rounds   byte: 0x3f, 0x43, 0x9e, 0xbd           moved by W0..W3
   8 rounds   byte: 0x1c, 0x51, 0xa7, 0xfb           moved by W0..W4
```

Two consequences, and they are the reason the grids below start where they start. An
instance asking for a leading zero below round 4 is UNSAT for arithmetic reasons, not
solver reasons — and `tests/test_sha256_cnf.py` proves that in the model. And the nonce
(word 3 of the header's second block) cannot move the PoW condition before **round 7**:
below that depth no nonce changes anything, which is what the guess baseline has to encode.

### The mining instance: search versus guessing

The guess side moves the nonce only, 32 message bits, as a miner does. The search side is
handed **all 512 message bits free**, which is strictly more freedom than mining gives; the
comparison is deliberately generous to search. Full run, 2026-12-04, 20 s per search row:

```
  7 rounds,  8 zeros: search 807,930 compressions-equivalent, 0 conflicts   guess median 171
  7 rounds, 12 zeros: search 800,615                                        guess median 26,851  ratio 0.034
  7 rounds, 16 zeros: search 841,494                                        guess median 12,033  ratio 0.014
  8 rounds,  8 zeros: search 920,560                                        guess median 2,436  ratio 0.003
  8 rounds, 12 zeros: search 917,092                                        guess median 49,201  ratio 0.054
  8 rounds, 16 zeros: search 906,520   (found 18 zeros, verified)           guess median  7,709  ratio 0.009
 12 rounds,  8 zeros: search 1,256,590                                      guess median 108     ratio 0.000
 12 rounds, 16 zeros: search 1,139,264   (found 18 zeros, verified)         guess median 131,073* (cap)
 16 rounds,  8 zeros: out of budget after 0 conflicts, 20.1s  (90,759 clauses)
 16 rounds, 16 zeros: out of budget after 0 conflicts, 20.1s
```

What this does and does not say. Every solved row was read back through
`sha256.compress` and verified — the solver finds real blocks, and at these depths it finds
them faster than a nonce loop, with zero conflicts: unit propagation plus the 8 PoW
clauses already decides it. **None of it is a mining result.** Eight leading zeros on an
8-round function is not eight leading zeros on 64 rounds; the table's content is the
*position of the wall*, which is between 12 and 16 rounds for a 20 s budget, and how far
search is from guessing below it. The 12-round 16-zero guess row is a capped trial (131,072
nonces is the loop's ceiling) and is printed as a lower bound, not as a measurement.

### Where the solver stops, and what a capped row means

Same instance shape (8 leading zeros), only the round count changes, 30 s per row:

```
   4 rounds   25,479 clauses  SAT              0 conflicts   504 decisions   2.96s = 512,702 equivalents
   8 rounds   47,239 clauses  SAT              0 conflicts   504 decisions   8.84s = 825,521 equivalents
  16 rounds   90,759 clauses  out of budget    0 conflicts   496 decisions  30.03s
  24 rounds  153,479 clauses  out of budget    0 conflicts   223 decisions  30.02s
  32 rounds  216,199 clauses  out of budget    0 conflicts   215 decisions  30.03s
  48 rounds  341,639 clauses  out of budget    0 conflicts   262 decisions  30.09s
  64 rounds  467,079 clauses  out of budget    0 conflicts   193 decisions  30.06s
```

The 16-round row is the interesting one and it is printed here because it moved: in the
first run of this table it solved in 28.11 s, in the run above it did not finish in 30.03 s.
Same model, same budget, 2 seconds of laptop. So the stopping depth of this solver is 16
rounds *plus or whatever the machine is doing*, which is exactly why a capped row is written
as "this Python CDCL did not finish" and never as a hardness statement. The three verdicts —
SAT (and verified), UNSAT, out of budget — are three separate words in the row formatter and
three separate tests, because collapsing the last two is how a slow laptop gets reported as a
proof. The solver has no watched literals and no VSIDS; a tuned engine is orders of
magnitude faster, so these are ratios, never a complexity claim.

### The guess is not a lottery below the mixing depth

The guess row in the grid above divides by a mean, and a mean only means "typical" when the
wins are independent draws. They are not, at shallow depth. `lottery_shape` measures the
layout of the winning nonces and compares it against `memoryless_shape`, a null derived in
the module (longest losing run `ln(window·p/ln 2) / -ln(1-p)`, first win `ln 2 / p`) and
validated on a simulated fair lottery before its ratios are quoted — 200 windows of 4,096
draws at p = 1/8 gave a longest losing run of 49 against the predicted 49.5.

```
   7 rounds, j=8, window 16,384: density 0.00391 against 0.00391 (per-header 0.00391-0.00391)
        adjacent 0.00000 from 0 of 768 wins | longest losing run 255 = 0.22x the fair 1,156
        first win 138 vs 177 fair | the win pattern repeats every 256 nonces, a lattice
   8 rounds, j=8, window 16,384: density 0.00409 against 0.00391 (per-header 0.00366-0.00549)
        adjacent 0.00000 from 0 of 804 wins | longest losing run 5,294 = 4.58x the fair 1,156, worst 8,253
        first win 2,248 vs 177 fair | 93 distinct win spacings and no period below 1,024
  16 rounds, j=8, window 16,384: density 0.00390 against 0.00391 (per-header 0.00299-0.00476)
        adjacent 0.00494 from 4 of 766 wins | longest losing run 1,093 = 0.95x the fair 1,156
        first win 204 vs 177 fair | 415 distinct win spacings and no period below 1,024
```

Three regimes, all measured, none of them a bias — the density is 2^-j wherever the nonce
reaches the byte at all:

- **Round 7 is an exact lattice.** The win pattern repeats with period 256, and every sampled
  header holds exactly its share (density `0.015625` at j=6, identical for every header, to
  the last nonce). A predicate that is periodic in the nonce has no tail: the wait is bounded
  by 255 nonces, *shorter* than a fair draw, and "guess a nonce" is not even the right
  description of what is happening.
- **Round 8 is structured and aperiodic.** No period below 1,024, 93 distinct spacings, and
  the losing runs are 4.6x what a fair lottery produces, worst case 8,253 dead nonces; the
  first win takes 2,248 nonces where a fair draw says 177.
- **Round 16 is fair.** 0.95x the fair longest run, adjacency 0.005 against the 0.0039 the
  density implies — Poisson noise. That is the regime mining is in.

This is why the grid's guess rows print median next to mean. Measured at 8 rounds over 64
trials: j=3 mean 505 nonces, median 50; j=4 mean 723, median 92 — against a fair 2^j of 8
and 16. The mean is inflated by the clusters, so it overstates a typical header and
understates a bad one; at 12–16 rounds mean (7.2) and median (5) agree with 2^j again.
`wp9_header_fairness.py` sees the same effect from the statistics side: its 8-round rows are
uneven because a 2,048-nonce window there is shorter than the clusters, so it measures one
cluster rather than a rate.

## WP9 — is the mining lottery the same lottery for every header?

A miner who could pick headers with better odds would not need a preimage attack: they would
need a *bias*. `wp9_header_fairness.py` tests for one. 24 header templates (inner-digest
templates and 24 real block headers with fresh Merkle roots), 2,048 nonces each, only the
nonce word moves. Per template the win rate at j = 1, 2, 3 leading zeros; one statistic, Q,
tests whether the template-to-template spread exceeds binomial sampling noise.

The χ² machinery is derived, not looked up: regularised upper incomplete gamma (series and
continued fraction, `sat`-free, `_gammainc_reg_upper`), its inverse by bisection for critical
values (`chi2_ppf`: 35.2 at df 23, α 0.05). The null behaviour of Q under a real spread is
derived too, `E[Q] = df · (1 + n·s²/(p̄(1−p̄)))`, and it is what makes the scan falsifiable —
Q must grow with n if the spread is real.

**Detector resolution first, from planted spreads** (200 draws each; a spread at the floor
fires about half the time, so the firing rate *is* the resolution):

```
relative spread 0.01 -> fires 9.0%      0.02 -> 21.0%      0.03 -> 53.5%
relative spread 0.05 -> fires 95.0%     0.10 -> 100.0%     derived floor 0.028
```

**The scan, full run 2026-12-04 (40.5 s, df 23, crit 35.2):**

```
             depth  j   p pooled  p min-p max      Q     p-value
        inner 8r   2      0.2340   0.0000-0.3340   1091.3   5.0e-216  FIRED
        inner 8r   3      0.1203   0.0000-0.2534   1492.9   8.4e-302  FIRED
       inner 16r   1/2/3  0.5019 / 0.2525 / 0.1249  Q 23.0 / 23.8 / 21.7   flat
       inner 32r   1/2/3  0.5010 / 0.2491 / 0.1244  Q 20.6 / 26.6 / 20.7   flat
       inner 64r   1/2/3  0.4991 / 0.2471 / 0.1248  Q  9.9 /  8.2 / 16.8   flat
  real headers     1      0.4977   0.4629-0.5308     44.1   0.005      FIRED
  real headers     2/3    0.2468 / 0.1234            21.5 / 16.9        flat
```

**A fired row has to survive getting bigger.** 15 rows read at α = 0.05 means 0.75 expected
false fires and P(at least one) = 0.537, so a fire is only news if Q grows when n does. The
fired deep row (real headers, j=1) was rerun at 4x the nonces, twice — same templates, and
with fresh Merkle roots:

```
if sd 0.01059 were real, at n=8,192 Q would be ~108 (3x critical); if noise, ~23
rerun, same templates:  Q 23.8 vs 35.2 (p 0.412) -> flat, sd 0.00106
rerun, fresh roots:     Q 22.5 vs 35.2 (p 0.490) -> flat, sd 0.00000
```

It was noise. **What that is worth:** choosing a template one spread above average saves
`log2(1 + sd/p)` bits, and the largest 95% upper bound anywhere in the table at mining depth
is **0.0605 bits**. A Bitcoin-relevant shortcut has to shave 67.7 bits, so header choice
leaves 67.6 of them still to find.

The 8-round fires are real and expected — at that depth the nonce has not finished reaching
the PoW byte, so templates differ by construction — and WP3 above supplies the mechanism:
below the mixing depth the predicate is a lattice or a clump, and a 2,048-nonce window there
measures one cluster rather than a rate. No header a node would accept is ever compressed for
only 8 rounds.

## WP10 — how much room a header has, and what that room is worth

The brief asks for a way to *calculate* the nonce, which treats the scarce resource as the
header's search space. WP10 counts that space on the fixtures and numbers what the target
actually demands.

```
work_bits     log2 of the trials the target demands. Rate x seconds. This is the wall.
freedom_bits  log2 of the distinct headers a miner may legally present. These are tries.
```

```
height      work   nonce   tstamp  extranonce  freedom  surplus   own-impl years
       0   32.00   32.0   12.93      64    108.93   +76.93     2.789e-02
  800000   77.62   32.0   12.93      64    108.93   +31.31     1.504e+12
  900000   78.85   32.0   12.93      64    108.93   +30.08     3.542e+12
  978630   79.04   32.0   12.93      64    108.93   +29.89     4.047e+12
  978631   79.04   32.0   12.93      64    108.93   +29.89     4.047e+12
```

At every fixture the freedom is bigger than the work: **2^108.93 headers may be presented against
2^79.04 demanded trials**, 29.89 bits of surplus choice at the newest block and 76.93 at genesis.
Extra freedom multiplies tries; it never divides trials. The only thing that could turn choices
into speed is **structure** — some members of a free family luckier than others. The years column
bills 2^79.04 at the midstate rate measured in the same run (4.879e3 SHA-256d/s here, against the
2.61e6 of hashlib in §Measured above, which is why this says 4.047e12 years where report.py says
7.55e9); the bits either side of it are rate-free. `nonce_field_only_sufficient` is False at
every fixture — the consensus fact that forces extraNonce to exist at all.

The structure test is the only statistic in the repo claimed able to detect a shortcut, so it is
planted before it is trusted. Batches of k headers, the deepest per batch, z against the best-of-k
null — and that null is closed form rather than simulated, because `depth = -log2(h / 2^256)` is
exactly Exp(rate ln2):

    E[max of k] = H_k / ln2      sd[max of k] = sqrt(sum 1/i^2) / ln2      E[X] = sd[X] = 1/ln2

so the design's floor is `3 sd(k) / sqrt(batches)`: **0.35 bits** at 256x256, 0.69 bits at 64x64.
In `TestTheDetectorFires`: planted shifts of 0.5, 2.0 and 10.0 bits recovered within 6 sigma of
nominal; selection made *after* hashing — the deepest 512 of a 65,536-real-hash pool re-batched as
though it were a free field — at z **+6.86**; a header whose last four rounds never finished mixing
at z **−12.06**, with its full-round control flat at −1.49. The blank control, 100 scans with
nothing planted, fires **0** times.

The scan, on the newest fixture, 65,536 real SHA-256d per field:

```
field           space  samples  eff_n    mean   mean_z  best/k mean        z  verdict
nonce           32.00    65536  65536    1.447     0.79      8.989     1.33  flat
merkle_root    256.00    65536  65536    1.440    -0.40      8.733    -0.89  flat
timestamp       12.93    65536   7800    1.466     1.41      9.077     2.09  flat
```

Nothing is lucky: not the nonce, not the Merkle root a pool rewrites whenever it likes, not the
timestamp. At this design size no free field is worth more than 0.35 bits of the 67.7 a
Bitcoin-relevant shortcut has to shave.

Two things that table carries and a quick reading skips. `eff_n`: the timestamp field has 7,800
distinct values inside the window a node accepts, so 65,536 samples of it are 7,800 observations —
graded as 65,536 it had reported mean_z **+4.08** instead of +1.41. And the **sign**: the
four-round lever's best-of-64 sits **2.78 bits under** its null, because a barely-mixed family has
no lucky members at all. That is structure with the wrong shape for a shortcut, and it is why
`verdict()` reads `|z| >= 6` instead of `z >= 6`. The same family at 256x256 reads 0.62 bits
*above* its null at z +5.35 — above the null, under the threshold — because a maximum statistic's
displacement is a function of k. The claim, the control and the resolution belong to one stated
design size (bug 19).

extraNonce is a convention and not a consensus rule, so the live test measures the thing that would
actually stop a pool from using more of it — 15 blocks near the tip on 2026-12-04, one 30 KB
request:

```
serialized 1,549,747-1,808,432 B    weight 3,980,190-3,997,700 WU    coinbase headroom 575-4,952 B
```

All 15 sit at or below 4,000,000 weight units and *above* one megabyte of serialized bytes, so
weight is the binding limit and the 1,000,000 figure is the witness-stripped base size — another
quantity (bug 20). A byte added to a coinbase is non-witness data and costs 4 WU, so even the
fullest sampled block leaves 575 bytes of room and a pool spends 8: the 64 counted bits of
extraNonce freedom are limited by pool software by a factor of about 70, not by the block, and
spending all 575 bytes would still buy tries rather than speed.

**What WP10 answers.** Choices are not what mining is short of. Against 2^79.04 required trials a
miner may present 2^108.93 headers, and across three free fields and 196,608 real hashes no member
of any family beats chance by more than the 0.35 bits this design could have seen. Calculating the
nonce is not the hard part of mining. The searching is, and the searching is the 2^79.04.

## What the tests caught, and what each one implies

Every entry below was a bug in code that looked correct, in the order it was
found. This is the empirical basis for §6 of the spec.

1. **Constants quoted from memory were wrong.** I asserted `K[60:64] ==
   [0x450ADD5B, 0x5601C5FB, 0x666E00D1, 0x76F988DA]` as "the" SHA-256 tail
   constants. They are not. `sha256.py:39` derives all 64 K and all 8 IV words
   from primes with `Decimal`, and the derivation disagreed with my assertion.
   The hashlib known-answer tests, including the million-`a` vector, confirm the
   derived values. *Implication: nothing in this programme is typed from memory,
   including constants I am certain about.*

2. **`target_to_nbits` dropped 8 bits silently.** It masked the mantissa to
   23 bits *before* testing bit 23, so the condition that forces the exponent up
   could never fire. A second bug sat next to it: `target << shift & 0x7FFFFF | 3`
   instead of `(3 << 24) | mantissa`. Both fixed at `pow_harness.py:40`, with the
   ordering constraint written down at the point it matters. Caught by the nBits
   round-trip test.

3. **`bit_length()` used where `ceil(log2())` was meant.** `simulate()` reported
   93 bits for exactly 2^92. Off-by-one on every power of two, i.e. on exactly
   the inputs a complexity table is made of. Fixed with `math.ceil(math.log2(x))`.

4. **Wrong field offsets, twice.** The timestamp is at byte 68, not 64 — bytes
   64:68 belong to the Merkle root, which is why the wrong test saw the message's
   own bytes echoed back. And a prev-hash byte assertion failed because Bitcoin
   displays hashes reversed relative to the wire, so `0xAB` lands at
   `OFF_PREV+31`, not `OFF_PREV`. Both now pinned as named constants and asserted
   directly at `tests/test_pow_harness.py:27`.

5. **A benchmark that measured nothing.** The naive PoW loop packed the next
   nonce into a *copy* of the wire bytes and then hashed the unmodified original,
   so every iteration hashed the same input; the midstate variant assembled a
   block of the wrong length from a 16-byte tail. Neither raised an exception.
   Fixed at `pow_harness.py:147` by mutating one `bytearray` at
   `NONCE_OFFSET`, and `header_tail_block` / `sha256d_from_midstate`
   (`pow_harness.py:125`, `:133`) were hoisted to module level so the measured
   path is the path the tests cover. *Implication: a performance number is a
   measurement claim and needs an equality test against the correct path, not
   just a timer.*

6. **A hand-typed 64-digit hex constant that was 59 digits.** The genesis target
   is now computed from the nBits value with shape assertions (`bit_length() ==
   224`, prefix `00000000ffff`) rather than transcribed. Same reason `hashlib`'s
   `hex()` stripping leading zeros broke two other expectations: literal digests
   are formatted as `f"{value:064x}"` everywhere.

7. **A test that could not pass.** `test_chain_links_at_least_once` required two
   fixtures to be parent and child; the fixtures were not. Rather than weaken the
   assertion, the fixtures were refetched to include an adjacent pair and the
   test is `test_adjacent_blocks_link`, with a skip that says why if the data is
   ever changed back.

8. **A genesis hash I could not reproduce from memory.** During this work I
   garbled it mid-sentence. It is therefore never hardcoded anywhere; it arrives
   as fixture height 0 from the API and is checked as data.

9. **`leading_zeros(b"\x00"*31 + b"\x0f")` — I expected 252, it is 4.** My
   expectation assumed the digest is read big-endian; Bitcoin compares the
   little-endian integer, so those four zero bits are the *low* bits of the
   PoW value and contribute nothing to the leading zeros. The code was right,
   the test was wrong. `tests/test_wp7_steering.py` now asserts both
   directions (`b"\xf0" + b"\x00"*31` -> 248) and ties `pow_value(d) < target`
   to `header.meets_target()`. *Implication: the endianness of a PoW value is a
   bug class that changes what "leading zeros" means, so it is pinned by a test
   rather than reasoned about.*

10. **A planted lever the scanner could not see.** The first `planted_bit_lever`
    wrote its prediction into bit 0 of `d[31]`, which is PoW bit 248 — the scan
    for the *top* bit reported nothing and the self-test looked broken. Second
    error in the same place: a planted leading-zero-copy lever is not a
    single-bit predictor at all, so no per-bit scan can find it. Fixed by
    planting at bit 255 and splitting into two levers, `planted_bit_lever` and
    `planted_lz_lever`, each matched to the instrument it validates. Also
    caught: my `5 x noise-floor` bar was not reachable at 2^12 samples
    (measured |z| 11.2 against a floor of 3.3), so the sample count went to
    2^13 and the bar to `3 x floor` with the reason written down.

11. **A binomial coefficient typed from memory.** WP8 was going to print "the weight-4
    space has C(256,4) = 271,586,800 masks". `math.comb(256, 4)` says 174,792,640. The
    module now derives it, along with the noise floor that follows from it. Two smaller
    instances of the same class in the same module: the first smoke run died on
    `pow_value(inner(w))` because `inner` is a hash *factory* (`.digest()` or nothing), a
    convention inherited from WP7 and not written down; and renaming WP7's private
    `_sha256d` to a public `sha256d` broke a test import, which the suite reported in four
    seconds. *Implication: arithmetic in a report line is a measurement claim; derive it,
    and let the suite own the names.*

12. **An expectation about a lottery that the lottery does not obey.** `brute_force_zeros`
    has a baseline test asserting the mean nonce count sits near the geometric expectation
    2^j. At 8 rounds, j=3 it failed: 154 against a bound of 96. The code was right and the
    density is exactly 2^-j; what is not fair is the *layout*. Measured: at 8 rounds the
    longest losing run is 4.58x what an independent draw produces (worst 8,253 nonces) and
    the first win takes 2,248 nonces where a fair lottery says 177, so a mean divides ratios
    for the wrong header. The test is now three: density is fair at every depth that has a
    nonce; mean and median both land near 2^j at 12-16 rounds; at 8 rounds the mean is
    strictly greater than the median and both bounds come from measurements at the test's own
    parameters (505 mean / 50 median at j=3, 723 / 92 at j=4). *Implication: "the rate is
    2^-j" and "the waits are geometric" are two claims, and only the first is a theorem.*

13. **A planted control that planted something else.** `_period` is the function that decides
    whether the winning nonces repeat, and it is only credible if a planted lattice is
    detected. The control was written as
    `_period([n % 7 == 0 for n in range(300)] and [n % 11 == 0 for n in range(300)], 64)` —
    Python evaluates `list and list` to the second list, so the case planted a period of 11
    while claiming 7, and would have passed whatever `_period` did. Found by reading the
    test, not by a failure. Replaced with defect injection: a period-7 lattice with one win
    displaced returns `None`, which is the property that matters — a printed period has to
    hold across the whole window, not merely repeat once. Also pinned: an all-win and an
    all-loss window have no meaningful period, and 256 Bernoulli(0.1) draws must not report
    one. *Implication: a self-test has to be checked for planting what its name says,
    because a passing control is indistinguishable from a missing one.*

14. **Two tables that contradicted each other, and a boundary that moved.** The mining grid
    reported 16 rounds "out of budget after 0 conflicts, 20.1 s" while the escalation table
    reported the same instance SAT in 28.11 s. Neither number was wrong; the two sections
    use different per-row budgets and neither printed it, so the report looked like it
    disagreed with itself. The header now prints both budgets. The escalation section also
    printed the 16-round row twice in full mode, because the grid's deepest row and the
    escalation control row were the same depth. *Implication: an unsolved row is a claim
    about a budget as much as about an instance, so the budget belongs in the table.* The
    sharper version of the same lesson came from the next full run: at 30 s, 16 rounds solved
    in 28.11 s one time and did not finish in 30.03 s the next. The depth at which this
    solver stops is load-dependent, which is exactly why a capped row is printed as "this
    Python CDCL did not finish" and never as a hardness result.

15. **A file that was not the paper.** Retrieving ePrint PDFs through Wayback with
    `web/2024id_/` returned 154,642 bytes for four different ePrint IDs — the same size four
    times, which is what a cached HTML error page looks like. Caught only because the
    stdlib PDF text extractor I wrote for this found no `BT/ET` text in it. The fix is to ask
    the availability API for the exact snapshot timestamp and use
    `/web/<timestamp>id_/https://eprint.iacr.org/<id>.pdf`. Separately, the ID 2008/469 was
    recalled rather than read off a search page, resolved to a real paper — on SHA-1
    disturbance vectors, not the preimage attack intended — and was discarded. *Implication:
    a citation ID is a transcribed fact, so it comes from a live search result; and a
    downloaded file is only the source it is believed to be once its own text says so.*

16. **Best-of-k graded against the wrong k.** `best_of_batch_z` divided the batch maximum's
    deviation by the sigma of a *single* depth instead of the sigma of the maximum of `k`,
    so the null it compared against was far too narrow. The blank control — 100 scans with
    nothing planted — fired **60 times out of 100**. Found by running the control, before
    the scan meant anything. After the fix the same control fires 0/100. *Implication: a
    statistic's null must describe the statistic, and a control that fires on nothing is
    the cheapest possible proof that it does not describe anything.*

17. **Bytes-times-eight, applied twice.** `extranonce_freedom_bits` returned bytes and the
    budget summed them as bits, so the freedom total printed **556.93** instead of 108.93 —
    64 became 512. *Implication: a unit conversion inside a sum needs a named quantity at the
    boundary, not a `* 8` in two places.*

18. **A sample count taken from the sampler, not from the field.** The timestamp field has
    7,800 distinct values in the window a node accepts, but a scan of 65,536 of it was graded
    as 65,536 independent observations. The mean-depth z read **+4.08**; graded against the
    7,800 the field can actually supply, **+1.41**. *Implication: a finite pool scanned
    repeatedly supplies `min(scans, members)` observations, and every z built on the scan
    count is inflated by a factor the field cannot pay for.*

19. **A lever whose size depends on the experiment.** The 4-round reduced header is the planted
    "definitely structure" control. At 64×64 it reads z **−12.06**; at 256×256 the same
    family reads z **+5.35** and the scan calls it flat. A maximum statistic's displacement
    from its null is a function of `k`, so at the larger design the lever is under threshold.
    *Implication: the design size belongs to the claim. A scan and its planted control must
    share one, and a resolution must be quoted with the `k` it was computed at — not
    converted silently when the table gets bigger.*

20. **A block-size limit asserted in the wrong unit.** The extraNonce headroom was computed
    from a 1,000,000-byte *serialized* ceiling. Live blocks on 2026-12-04 serialize to
    **1,549,747–1,808,432 bytes** — 15 out of 15 above that ceiling — because the 1,000,000
    figure is the *base* (witness-stripped) size and the binding limit is weight
    (**4,000,000 WU**). Found by the live test, not by reading: the constant had survived
    several offline-green runs. *Implication: a limit taken from memory is a claim about a
    unit as well as a number, and a spec constant that no live check touches is
    unvalidated no matter how green its tests are.*

21. **A tolerance that compared rounding error.** `assertAlmostEqual(laptop_seconds /
    network_seconds, network_hps / laptop_hps, places=1)` on a ratio of 2e17 is an
    *absolute* tolerance, so the assertion was checking the last few representable steps of
    a float. It passed one run and failed the next with
    `2.110400293652531e+17 != 2.1104002936525306e+17 within 1 places (32.0 difference)`.
    Both timing assertions are now relative (compared in log2). *Implication: for
    quantities that span orders of magnitude — everything in this repo — a decimal-place
    tolerance is not a margin, it is an accident.*

22. **A cardinality constraint that denied the wrong column.** `add_at_most` builds a
    sequential counter whose cell (i, j) means "at least j of `lits[0..i]` hold", and denies
    the last literal of the column *above* the limit; that denial is the whole constraint.
    The first version built the chain one column too high, so "at most k" admitted k+1.
    Restored and re-measured: at `n = 4, limit = 2` it wrongly satisfied 4 of the 16
    assignments — exactly the ones with three literals true — and on the differential model
    it cost more than correctness. The one-round question, which the fixed encoder settles
    exactly (UNSAT, UNSAT, SAT ⇒ minimum 3), degraded to "proven ≥ 2, achieved 3, not
    exact", and the two-round question spent **286 s** with fourteen consecutive
    out-of-budget rows, ending in a witness found at limit 18 and no bound at all.
    *Implication: an encoding that is one level too weak does not merely print a worse
    number, it loses the ability to close the answer — and a 286-second shrug looks like a
    hard problem, not like nine lines of my own counter.*
23. **A counter that declared every non-empty assignment impossible.** Its sibling, found in
    the same sitting: the cell clause omitted its own antecedent literal — `[-at(i-1,j-1),
    at(i,j)]` instead of `[-lits[i], -at(i-1,j-1), at(i,j)]` — so one true literal chained
    all the way into the denied column. Measured at `n = 4`: 7 of the 16 assignments wrong,
    every one of them with at least one literal true. Restored on the model, it reported
    **`>= 9` at one round and `>= 18` at two rounds** — the maximum activity the model can
    express, quoted as a proven floor, in 1.8 s and 6.7 s, where the true minima are 3 and 7.
    The scan only stopped because `limit >= n` takes the vacuous branch and adds no
    constraint, so the "witness" was a pair found with no cardinality constraint at all.
    *Implication: a vacuously-UNSAT encoding produces the strongest result and the fastest
    run — the two things a search is supposed to deliver — and nothing in its own output
    distinguishes it from a theorem. The enumeration and the witness recount are the only
    things that do.*

The pattern is not random: bugs 1, 6 and 8 are all *transcribed facts*, bugs 2-4
are *boundary and representation* mistakes in code I believed was finished, and
bug 5 is a *measurement that never measured*. Bugs 9 and 10 are the same
failure modes in my *expectations* rather than in the code: a convention
assumed, an instrument pointed at the wrong bit, a threshold believed without
computing; bug 11 is the same habit in a sentence I was about to print. §6 of
the spec — derive don't
transcribe, verify with an independent code path, never quote your own timer
before validating the rig — is written as it is because of these three clusters.
Bug 13 is the newest failure mode and the quietest: a control that passes without testing
anything. Bugs 16-21 are all one habit in different clothes: *a denominator taken from
the wrong place* — the sigma of one draw instead of the maximum of k, bytes counted as
bits, the scan count used where the field's cardinality belongs, the null of one design
size read as the null of another, the byte ceiling applied where weight binds, decimal
places applied where a ratio lives. Two of them (16 and 20) were caught by an instrument
rather than by my reading, which is the only reason they are cheap: 16 was a blank
control that fired 60 times, 20 was one 30 KB live request. The other four I only found
because the printed number looked wrong.

Bugs 22 and 23 are a fourth cluster, and the one this programme can least afford: *an
instrument whose error is invisible in the shape of its output.* One defect made the proven
floor the maximum the model can express — `>= 18` at two rounds, delivered in 6.7 s, where the
truth is 7 — which is the strongest-looking answer the table could contain. The other made the
same encoder unable to close an answer it had closed exactly, and delivered a 286-second
shrug. Neither prints anything suspicious: one is fast and strong, the other slow and honest,
and I only have both numbers because I restored each defect and ran it. That is why every
figure in the WP4 activity table is enumerated by a solver-free count, recounted from
`compress`, or reproduced by an independent sampler before it is printed.

## Gaps

- **WP1 partially closed, and the closure is a retrieval trick.** ePrint still returns `403`
  on every direct PDF from this machine. PDFs do come through the Wayback `id_` route —
  `curl https://archive.org/wayback/available?url=eprint.iacr.org/2026/353.pdf` for the
  snapshot timestamp, then `http://web.archive.org/web/<ts>id_/https://eprint.iacr.org/2026/353.pdf`.
  Text of 2009/479, 2009/477 and 2026/353 is extracted with a stdlib Flate stream reader.
  Not done: the extracted text has not yet been cross-checked against each paper's archive
  abstract, so `best-known-bounds.md` still quotes no body figure, and the 46/47-step
  complexities (2026/353) remain NOT RETRIEVED. Until that check runs, the extractor is an
  unvalidated instrument and its output is not a citation.
- **WP3's encoder works; its reach does not.** The model is verified against `compress` at
  every depth and by 64-round unit propagation, and it solves the instances a self-written
  CDCL can solve — up to 12 rounds of the mining shape comfortably, 16 rounds at the edge of
  a 30 s budget and load-dependent. No published reduced-round result has been reproduced,
  and nothing about 64 rounds follows from any row in the table.
- **WP4's second exit criterion is met at four rounds, and only for a difference I chose.**
  `wp4_diff.py` is the model and the search, and its `>=` rows are the first statements in this
  repo about *every* pair of a pinned input difference rather than about a sample of them.
  Three things keep that short of "no characteristic survives": the difference is pinned by
  `delta_words` rather than chosen by the search, the objective is **word** activity rather
  than differential probability, and the exact answers stop at one round — at *r* = 2, 3, 4 the
  proven floor is `2r+1` against an achieved `r(r+1)+1`, with the levels between unproven at
  30 s each. Reaching 64 rounds with it is beyond `sat.py` for the same reason WP3 stops at 16.
- **WP5 not started.** No reproduction of a published reduced-round preimage attack. WP3's
  encoder is the natural starting point and is the reason WP5 is now cheaper than it was.
- **WP6 is ongoing by construction.** The perimeter watch is the live ePrint query list in
  `best-known-bounds.md`; the most recent run is 2026-12-04 and the collision line (38 and
  39 steps, several groups claiming a record inside nine months) is still unresolved.
- **WP7, WP8 and WP9 test a header template, not a mined block.** WP7/WP8's 80-byte template
  holds everything fixed except the nonce, which is what mining does, but it does not
  model the freedom a miner really has over the Merkle root and the timestamp. WP9 closes
  part of that gap — 24 real headers with fresh Merkle roots, same odds as the inner
  templates — and finds at most 0.0605 bits there. WP10 closes the *counting* half of it:
  the three free fields are enumerated and their widths measured, including a live check
  of what limits extraNonce. It does not scan a real block's Merkle tree.
- **WP10's scan is three fields, at one design size.** The merkle_root family is a hash of a
  counter standing in for a coinbase-13-bytes-plus-coinbase-transaction mutation, so it
  proves "this field's depths are flat under counter mutation", not "under every legal
  coinbase rewrite". The version field is counted at 0 bits by default (24 under version
  rolling), the height-dependent fields are not enumerated at all, and the scan covers
  2^32 of a 2^108.93 space at 0.35-bit resolution. Flat there is not flat everywhere; it is
  the only place the measurement could be made.
- **The live tests depend on mempool.space.** Overridable with `SEC_ESPLORA_URL`;
  they are opt-in and skipped by default so the suite stays runnable offline.
