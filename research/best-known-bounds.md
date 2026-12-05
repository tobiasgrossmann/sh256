# SHA-256 — best known attacks, as of 2026-12-04

WP1 of `sha256-preimage-research-spec.md`. Every row is anchored to an ePrint
record, not to memory. Read this before quoting any number in the spec.

## How these figures were obtained

Sources: the Cryptology ePrint Archive search and paper pages (`eprint.iacr.org`),
fetched 2026-12-03 and 2026-12-04, plus the **PDF bodies** of six papers retrieved
2026-12-04 by the archive route documented at the end of this file — 2009/477, 2009/479,
2024/349, 2026/232, 2026/353, 2026/1080. Each was identified from the title page in its own
extracted text before anything was copied from it.

- **VERIFIED (abstract)** = the figure is printed in the archive's own abstract.
- **VERIFIED (body)** = the figure was read in the paper's PDF, in this repo, by the
  commands below. Where a paper's table and its abstract both carry a figure, both are
  noted.
- **CITED-BY** = the figure appears in a paper we have read, quoting a paper we have not
  read. It is a secondary source and stays marked as one.

### The extraction is an instrument, so it was validated before use

The PDFs have no text layer that a naive reader handles. Three defects, all found before
any figure was copied:

1. Ligatures arrive as octal codes: `\034rst` = *first*, `\036cien t` = *efficient*,
   `\050` = `(`, `\243` = `×`.
2. Superscripts are flattened with no marker, and the decimal point of a decimal
   exponent extracts as a colon: `2 254 : 5` **is** 2^254.5. `2 16 \243 10 words` is
   2^16 × 10 words.
3. Some fonts are letter-spaced so hard that `"42-step"` is not in the text at all —
   matching has to strip whitespace. `ep_2009_477.txt` returns zero hits for `251`
   space-insensitively until whitespace is removed, then yields
   `42step-reducedSHA-256withtimecomplexity2251:7`.

Validation, before any figure below was copied. Four independent agreements:

1. The abstract text of 2026/353 appears verbatim in its own extracted body.
2. 2009/479's body states `The time complexity for 41-step SHA-256 is 2 253 : 5 compression
   function operations and the memory requirement is 2 16 × 10 words` — its abstract's figure.
3. 2009/477's body states 2^251.7 with memory of order 2^12, which is both its own abstract's
   figure and the value 2026/353 independently prints for that attack.
4. Two papers recompute each other's arithmetic and land on the same numbers. 2024/349 works
   EUROCRYPT 2013's 31-step attack back from l ≈ 34 and μ ≈ 3.5 to **2^65.5** and 2^34, which
   is what 2026/232's Table 1 prints for the same attack. And 2026/232's own 36-step figure
   reproduces exactly under the decoding rule: `2 22 + 53 + 32` over `2 12 : 6` is
   2^(22+53+32−12.6) = **2^94.4**, the number in its abstract. A decoding rule that survives
   arithmetic is a rule, not a guess.

One more instrument note: Table 1 of 2026/232 prints **2025** in its year column for the
paper's own 36- and 37-step results, and **2023** for 2024/349's 2^49.8 improvement
(ePrint 2024/349, EUROCRYPT 2024). Those are version-history artefacts in a secondary table,
not dates to quote; the ePrint IDs and the published venues are what this file cites.

A download was discarded earlier and the lesson is in the file: ePrint ID 2008/469 was
recalled rather than read off a search page, and the paper that number belongs to is on
SHA-1 disturbance vectors — a real paper, the wrong source. Every file quoted here was
identified by its own title text.

## Preimage attacks on SHA-256

This is the family relevant to mining. All are *step-reduced*: they attack fewer
than the 64 rounds of the real function. Times and memories below the 41-step row
are read from Table 1 of 2026/353 (its own results carry the section reference; the
older rows are that paper's citations of the original work). "Pseudo" is the
pseudo-preimage cost the preimage cost is derived from, via the generic
2^(t+n/2+1) conversion the paper states as Fact 9.99 of its reference [28]. "DOF"
is the paper's minimum number of degree-of-freedom bits, which is the budget the
attack has left to work with.

| Steps (of 64) | Preimage time | Memory | Pseudo | DOF | Source | Status |
|---|---|---|---|---|---|---|
| 24 | 2^240 | 2^16 × 64 bits | 2^240 | — | Isobe, Shibutani, as Table 1 of 2026/353 | VERIFIED (body, secondary table) |
| 41 | **2^253.5** | 2^16 × 10 words | 2^249 | — | 2009/479 Sasaki, Wang, Aoki — *Preimage Attacks on 41-Step SHA-256 and 46-Step SHA-512* | VERIFIED (abstract + body) |
| 42 | **2^251.7** | 2^12 | 2^245.3 | 0 | 2009/477 Guo, Matusiewicz — *Preimages for Step-Reduced SHA-2* (2026/353 cites the published version as Aoki, Guo, Matusiewicz, Sasaki, Wang) | VERIFIED (abstract + body, and independently in 2026/353 Table 1) |
| 43 | 2^251.8 | 2^11 | 2^245.6 | 10 | 2026/353 App. B.3, improving 2^254.9 [2] | VERIFIED (body) |
| 44 | 2^251.9 | 2^10 | 2^245.9 | 10 | 2026/353 §5.1 | VERIFIED (body) |
| 45 | 2^253 | 2^10 | 2^248 | 8 | 2026/353 App. B.5 | VERIFIED (body) |
| 45 | 2^255.5 | 2^6 | 2^253 | — | Khovratovich, Rechberger, Savelieva — *Bicliques for Preimages* (FSE 2012): the record 2026/353 breaks, which stood for a decade | VERIFIED (body, in 2026/353 Table 1) |
| **46** | 2^254.5 | 2^10 | 2^251.1 | 5 | 2026/353 §5.2 — *the first preimage attack on 46-step SHA-256* | VERIFIED (abstract + body) |
| **47** | **2^255.6** | 2^5 | 2^253.2 | 3 | 2026/353 §5.3 — *the first preimage attack on 47-step SHA-256*, the current step-count record | VERIFIED (abstract + body) |
| 52 | *pseudo*-preimage only, **not** a preimage | — | 2^255 | — | Khovratovich, Rechberger, Savelieva (FSE 2012), stated in the body of 2024/349 | CITED-BY (both readings are secondary; the biclique PDF was not fetched) |
| full 64 | — | — | — | — | **no published preimage attack on full-round SHA-256 was found in this search** | checked negative, see below |

**The record paper, identified from its own PDF:** *Dual-Syncopation Meet-in-the-Middle
Attacks: New Results on SHA-2 and MD5*, Jian Guo, Haoran Li, Meicheng Liu, Shichang Wang,
Tianyu Zhang (NTU Singapore; IIE CAS; UCAS). ePrint page metadata: "A major revision of an
IACR publication in EUROCRYPT 2026." The paper states its own conversion rule and its own
limits — it is the source for the DOF column, and it is the source that calls the advantage
"marginal" and answers that objection in its introduction. The paper says its full version,
code and results are at `github.com/desert-oasis/dual-sync-MITM`, and that the authors
implemented the 44-step attack on SHA-256 with reduced matching bits and thereby verified the
theoretical complexity empirically. **That repository has not been inspected from here** — it
is the obvious starting point for WP5, and the claim about it is the paper's, not ours.

**A pseudo-preimage is a different, easier problem, and the 52-step row is one.** Given a
chaining value and part of the message, find the rest so that the compression output matches
— the fixed-input requirement of a real preimage is dropped. The 52-step figure therefore
does **not** say anyone has come within 12 rounds of SHA-256 in the sense mining cares
about: the preimage depth is 47. And the 52-step pseudo figure is 2^255, i.e. **1 bit**
below exhaustive search of a 256-bit output, on a function 12 rounds short — the least
advantage any row in this family takes.

2026/353 states the conversion it uses ("for an n-bit iterated hash, a pseudo-preimage
attack with complexity 2^t … can be converted into a preimage attack with complexity
2^(t + n/2 + 1) by an unbalanced meet-in-the-middle step; see Fact 9.99 of [28]"), and the
intuition is stated right after it: generate a few pseudo-preimages, then combine them
against 1-block chaining variables from the IV. **The formula as extracted cannot be read
literally for n = 256** — it would turn the paper's own 2^251.1 pseudo-preimage into
2^380. Either the superscripts of that sentence survive extraction wrongly (the most likely
explanation, given the defects listed above) or n is not 256 in that sentence. So this table
does not use the formula; the pseudo column is the paper's own and is reported as printed.
Empirically, across the seven rows above, the paper's preimage cost sits **2.4 to 6.4 bits**
above its pseudo cost.

**Read the last column of the ladder, not only its first.** Compare every row against
2^256, the exhaustive search of a 256-bit digest, and the step count goes up while the
work saved goes down: 4.2 bits at 43 steps, 4.1 at 44, 3 at 45, 1.5 at 46,
**0.4 bits at 47** — and DOF falls from 10 to 3 over the same range. The 2026 record
is a real advance in *depth*, and in the currency mining is measured in it is worth
less than half a bit on a function that is still 17 rounds shorter than SHA-256.

Within the 41–47 step band the best saving any published attack gives is **4.3 bits**
(2^251.7 at 42 of 64 rounds, 2009/477), so the deepest attack and the cheapest attack
are two different papers seventeen years apart, and 2026 bought depth rather than work.
Quoted across the whole ladder the saving is not comparable at all — the 24-step row
"save" 16 bits, but only because 40 of the 64 rounds were deleted first. The number
that matters for mining is the trend at the deep end, and the deep end has not arrived
at round 64.

SHA-512 for comparison: first preimage attack on 51 steps at 2^511.7, memory 2^12,
improving the decade-old 50-step 2^511.5 (2026/353 Table 1, VERIFIED body). MD5:
the same paper improves full 64-step MD5 to a preimage at **2^122.4**, memory 2^14,
against 2^123.4 from Sasaki–Aoki (EUROCRYPT 2009) and Sasaki et al. — the only case in
this table where a full-round hash function has a published preimage attack faster
than exhaustive search, and MD5 is a different, 30-year-old design, not SHA-256.

## Collisions on SHA-256 — irrelevant to mining, but the most active area

Collision attacks are reported here because that is where 2026 progress is
concentrated, and because a reader will otherwise mistake "collision on 39 steps"
for progress toward the mining problem. It is not (see the last section).

| Steps | Variant | Time | Memory | Source | Status |
|---|---|---|---|---|---|
| 18 | collisions for the actual function (differential paths given to 23) | — | — | 2008/142 Sanadhya, Sarkar | VERIFIED (abstract) |
| 24 | collision | practical | — | Indesteege, Mendel, Preneel, Rechberger, SAC 2008 — via Table 1 of 2026/232 | VERIFIED (body, secondary table) |
| 27 | collision | practical | — | Mendel, Nad, Schläffer, ASIACRYPT 2011 — via Table 1 of 2026/232 | VERIFIED (body, secondary table) |
| 28 | collision | practical | — | Mendel, Nad, Schläffer, EUROCRYPT 2013 — via Table 1 of 2026/232 | VERIFIED (body, secondary table) |
| 31 | collision, two-block, standard IV | 2^65.5 | 2^34 | Mendel, Nad, Schläffer, EUROCRYPT 2013 | VERIFIED (body, twice: 2026/232's table, and 2024/349 re-derives 2^65.5 from that paper's l≈34, μ≈3.5) |
| 31 | same, improved | 2^49.8 | 2^48 | 2024/349 Li, Liu, Wang (EUROCRYPT 2024) | VERIFIED (body of the paper itself, and of 2026/232's table — same figures) |
| 31 | **collision actually computed** | 2^19.8 | — | Li, Liu, Wang, Dong, Sun — *The First Practical Collision for 31-Step SHA-256*, ASIACRYPT 2024 | VERIFIED (in 2026/232's table; the paper's own PDF not read) |
| 35 | collision, practical | not retrieved | — | 2026/1080 Li, Liu, Wang, Shi, i=0 — "improving the best practical collision attacks on SHA-256 and SHA-512 by 4 and 6 steps" | VERIFIED (abstract) |
| 36 | collision | 2^71 | not retrieved | 2026/1080 | VERIFIED (abstract) — **contradicts the next row; see below** |
| 36 | collision | 2^94.4 | 2^12.6 | 2026/232 Zhang, Li, Gao, Wang §5.2 — its 6,516 ≈ 2^12.6 pre-images were found "within two weeks" | VERIFIED (body) |
| 37 | collision | 2^122.2 | 2^34.9 | 2026/232 §5.1 — T = 2^35.3 + 2^119.1 + 2^122 ≈ 2^122.2 | VERIFIED (body) |
| 37 | collision, matching phase refined "as suggested during the review process" | **2^119.1** | 2^39.9 | 2026/232 (its abstract's headline figure) | VERIFIED (body) |
| 37 | "Li et al. proposed collision attacks up to 37-step SHA-2" at CRYPTO 2026 | not retrieved | — | named in 2026/1120 | CITED-BY |
| 38 | **semi-free-start** | practical | — | Mendel, Nad, Schläffer, EUROCRYPT 2013 — via Table 1 of 2026/232 | VERIFIED (body, secondary table) |
| 38 | "the first classical collision attack on 38-step SHA-256" | 2^104.3 | — | named in 2026/2867 | CITED-BY — **re-read before use** |
| 38 | "a collision for 38-step SHA-256 **from the standard initial value**, to our knowledge the first" | not retrieved | — | 2026/2913 Goldzweig | VERIFIED claim; complexity NOT RETRIEVED |
| 39 | **semi-free-start**, the first practical one at this depth (prior 38, EUROCRYPT 2013) | "practical" | — | 2024/349 | VERIFIED (abstract + body) |
| 39 | "below the 2^128 birthday bound" | below 2^128 | — | 2026/2867 Gong, Wei, Zhang, Wei | VERIFIED claim; exact figure NOT RETRIEVED |
| 39 | "pushing collision attacks on SHA-2 to 39 steps" | not retrieved | — | 2026/1120 Li, Zhang, Li, Liu, Qian, Zhu | VERIFIED (abstract) |
| 47 | **free-start**, from the paper's own 47-step preimage attack by the conversion of Li, Isobe, Shibutani (FSE 2012); improves the previous best *theoretical* free-start collision by 2 rounds on SHA-256 and 1 on SHA-512 | inherits the preimage costs above | — | 2026/353 §1, contribution 4 | VERIFIED (body) that the claim is made |

SHA-512 in the same papers: 28 steps practical and 31 steps at **2^115.6** (2024/349,
each improving the ASIACRYPT 2015 record, which stood at 27); practical collisions
only at 29 steps as of May 2026, raised to **35** by 2026/1080, whose theoretical
line is 36 steps at 2^136. That paper also reports the *negative*: at 38 steps
(i = 3) "the uncontrolled differential probability is too low to be used for
effective attacks" — the most explicit stop sign in this literature.

Three caveats have to travel with this table.

*Variants are not on one ladder.* A **free-start** collision is given a chosen chaining
value; **semi-free-start** fixes half of it; a collision **from the standard IV** is the
strongest and is what "a collision on SHA-256" means in practice. 47 free-start steps,
39 semi-free-start steps and 37 steps-from-the-IV are three different problems, and
abstracts routinely blur them.

*Read the dates.* 2026/232 (Feb), 2026/1080 (May), 2026/1120 (Sep), 2026/2867 (Nov) and
2026/2913 (Nov) each claim a step-count record inside nine months. The 36-step line is a
clean example: two groups, four months apart, both saying "first", at 2^94.4 and 2^71 — a
23-bit gap for the same step count, because they inject different message differences.
And 2026/2913 claims the first 38-step collision from the standard IV while 2026/2867
describes Li et al. as having given the first 38-step attack. Treat 36/37/38/39 as a live
priority dispute, not a settled ladder.

*Three of the November 2026 papers cannot be checked from here.* 2026/2867, 2026/2913 and
2026/1120 have no Wayback snapshot as of 2026-12-04 (the availability API returns no
closest snapshot), so every figure in their rows stays exactly as marked — abstract wording
or a citation — until someone reads a PDF.

**None of it is a mining attack.** A collision needs two messages the attacker writes;
mining needs a preimage of a target range for a header whose Merkle root the attacker does
not choose freely. That is a second-preimage-shaped problem, and the practical 2^19.8 result
above does not touch it — it is a collision on a function with 33 of 64 rounds deleted.

## Quantum

| Steps | What | Source | Status |
|---|---|---|---|
| 38 (SHA-256), 39 (SHA-512) | dedicated quantum collisions, improving the classical 31 and 27 known then | 2021/292 Hosoyamada, Sasaki | VERIFIED |

No published attack beats Grover's 2^128 for full-round SHA-256 preimages.
The 2021/292 result is a *collision* result on step-reduced SHA-2; it does not
touch the mining problem.

## Attacks that are real and deployed-adjacent (not SHA-256 breaks)

- 2026/2635 Strenzke — multi-target **second-preimage** herding attack (Kelsey–
  Kohno style) on the message hashing of HSS/LMS and XMSS with SHA-256 and
  truncated SHA-256/192. VERIFIED from abstract.
- 2022/1061 Perlner, Kelsey, Cooper — *Breaking Category Five SPHINCS+ with
  SHA-256*, against the scheme's distinct-function multi-target second-preimage
  assumption. VERIFIED from abstract.
- 2026/128 Hosoyamada — Merkle–Damgård in its strengthened form (the SHA-256
  case) is **not** classically indifferentiable from a variable-input-length
  random oracle because of length extension, but **is** publicly
  indifferentiable. This is the precise modern statement of the length-extension
  caveat. VERIFIED from abstract.
- 2009/552 — 26-step **DHA-256** at 2^223.82: a different, non-standard function
  built to strengthen SHA-256. Listed only so it is not mistaken for SHA-256.

None of these inverts SHA-256. They attack what a *scheme* assumes about the
hash, which is a different and sometimes softer target.

## Checked negatives

Searched the archive on 2026-12-03 and found:

- `title:SHA-256 AND title:preimage` → 1 paper (2009/479).
- `"SHA-256" preimage` → 13 results; none is an attack on full-round SHA-256.
- `"SHA-256" distinguisher` → 6 results; none is a full-round SHA-256
  distinguisher. The closest is 2014/945, a boomerang distinguisher on
  **48-step SHA-512** at practical complexity 2^51 (VERIFIED) — SHA-512, and a
  distinguisher, not a preimage.
- `"SHA-256" "second-preimage"` → 4 results; none is a second preimage on
  full-round SHA-256 itself.

A search finding nothing is not proof that nothing exists. It is the state of
the public record on the date above, produced by the queries listed in the next
section so it can be repeated.

## Why none of this reaches Bitcoin

The step-count tables measure a margin on **rounds**. Mining is measured in
**work**. Converting between them is where hand-waving usually happens, so here
are both margins, from `python3 report.py` on 2026-12-03:

```
live difficulty            1.451e+14  (47.0 bits)
expected trials/block      6.232e+23  (79.0 bits)
network hashrate           9.649e+20 H/s  (69.7 bits)
best honest laptop rate    2,613,946 SHA-256d/s   (hashlib, SHA-NI, 1 thread)
work in 1 ms               2.61e+03 hashes  (11.4 bits)
required speedup           2.38e+20x  (67.7 bits shaved off double SHA-256)
full brute force at 2^256  would need 245 bits shaved
```

- The best saving in the deep band (41–47 steps) is **4.3 bits** (2^251.7, 2009/477,
  42 of 64 rounds). The current step-count record, 47 steps (2026/353), saves
  **0.4 bits**: deeper attacks get closer to exhaustive search, not further from it.
- Finding a block by brute force requires beating **2^79**, not 2^256, because the
  PoW target is a range rather than a fixed digest.
- The user's premise — the nonce in milliseconds on a laptop — requires beating
  **2^79** with about **2^11** hashes. That is **67.7 bits** of speedup.
- Published reduced-round work covers 4.3 of those 67.7 bits, on a function with 22
  of its 64 rounds deleted, and no known technique converts it to 64 rounds.

So the honest reading of 2026: SHA-256 preimage analysis made real progress —
45 to 47 steps is the first move on the preimage record in a decade — and that
progress moved the round margin from 19 to 17. Look at the cost column though: the new
record is 2^255.6, *above* the decade-old 45-step biclique's 2^255.5. The advance is in
rounds reached, not work saved. For mining, the work margin did not move by any number
of bits that matters.

## Reproducing this table

ePrint searches used (HTML output; `format=json` is not supported):

```
"SHA-256" preimage
title:SHA-256 AND title:preimage
title:SHA-2 AND title:preimage
"SHA-256" pseudo-preimage            -> 18 results, none full-round
"SHA-256" distinguisher
"SHA-256" semi-free-start
"SHA-256" "second-preimage"
"SHA-256" collision attack
```

Note on the search engine: it stems terms and spell-corrects quoted phrases, so
`"reduced-round SHA-256"` silently became `"reduce-round SHA-256"` and
`"semi-free-start"` became `"semi-free-smart"`. Verify the echoed query on every
run or the search may answer a different question than the one asked.

The archive's own PDF URL is 403 from this machine, but the same files are on the Internet
Archive, and that is the route every **VERIFIED (body)** row above came through:

```
curl -s "https://archive.org/wayback/available?url=eprint.iacr.org/2026/353.pdf"
#  -> {"archived_snapshots":{"closest":{"timestamp":"20260420182304", ...}}}
curl -sL -o 2026-353.pdf \
  "http://web.archive.org/web/20260420182304id_/https://eprint.iacr.org/2026/353.pdf"
head -c 8 2026-353.pdf        # must print %PDF-; four "PDFs" once were one cached HTML page
```

The `id_` suffix is what makes it work: without it the archive serves its own page chrome
instead of the file.

Snapshot status on 2026-12-04, which is what decides whether a row can be verified at all:

| | ePrint IDs |
|---|---|
| snapshot present, read | 2009/477, 2009/479, 2024/349, 2026/232, 2026/353, 2026/1080 |
| **no snapshot** | 2026/1120, 2026/2867, 2026/2913 |

The three unavailable ones are all November-or-later submissions, which is why they are the
only rows still resting on abstract wording or a citation. To close them: retry the
availability API later (a snapshot appears once someone archives the paper), or get the
published versions from a library.

Text came out of the PDFs with a 46-line stdlib script: inflate every `FlateDecode` stream,
keep what sits between `BT` and `ET`, print the `Tj`/`TJ` operands, collapse whitespace. It
is deliberately dumb and it is where the three extraction defects described at the top come
from — the script decodes none of them. It lives in `/tmp` and its output lives in `/tmp`,
so neither survives a reboot and no paper text is stored in this repo. If WP1 or WP5
continues, the right move is to promote it into the repo with a synthetic test that pins the
three decodings (octal ligatures, colon-for-decimal-point superscripts, letter-spaced fonts)
— that is a gap, and it is the reason the numbers above were cross-checked four ways
instead of read once.
