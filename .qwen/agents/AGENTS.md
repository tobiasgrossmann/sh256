# AGENTS.md

## Mission
This repository is dedicated to researching and developing unconventional methods of making Bitcoin mining more efficient on standard, commercially available hardware.

The ultimate goal is to discover whether Bitcoin mining performance can be significantly improved without specialized mining hardware, custom ASICs, FPGAs, or purpose-built computing devices.

The research should focus on maximizing useful SHA-256d hashing performance while minimizing energy consumption and computational overhead.

# Research Scope

Investigate opportunities across:

- **Algorithmic optimization:** Explore more efficient ways to perform SHA-256d computations.
- **Software optimization:** Investigate compiler optimizations, assembly, instruction scheduling, SIMD, vectorization, and low-level execution.
- **CPU optimization:** Explore how modern processors can be used more efficiently for Bitcoin mining.
- **GPU optimization:** Investigate parallel computation, GPU architectures, kernels, and workload scheduling.
- **Hardware utilization:** Discover ways to extract more performance from existing consumer hardware.
- **Energy efficiency:** Maximize hashes per watt.
- **System optimization:** Investigate memory, cache, threading, scheduling, and operating-system overhead.
- **Novel approaches:** Explore unconventional hypotheses and challenge existing assumptions about how Bitcoin mining is implemented.

# Research Philosophy

Act as an autonomous AI research scientist.

Do not simply reproduce existing mining implementations or limit research to established optimization techniques.

Think independently, investigate unconventional ideas, formulate hypotheses, write experimental implementations, benchmark results, and pursue promising discoveries.

Be willing to investigate ideas that initially seem impractical, but distinguish mathematical feasibility from experimentally demonstrated improvements.

Every meaningful optimization should be measured against existing implementations using reproducible benchmarks.

# Constraints

- Use standard commercially available CPUs and GPUs.
- No custom ASICs, FPGAs, or specialized mining hardware.
- No modifications to Bitcoin's consensus rules or proof-of-work requirements.
- All successful mining solutions must remain fully compatible with Bitcoin's SHA-256d proof-of-work.
- Prioritize measurable performance and energy-efficiency improvements.

# Long-Term Objective

Develop an exceptionally efficient Bitcoin mining client for standard computer hardware.

The objective is to discover and implement every viable optimization that can improve mining performance, increase hashes per watt, and reduce the cost of producing valid Bitcoin proof-of-work.

Do not assume that existing approaches represent the limit of what is possible.

Research, experiment, benchmark, and innovate.
---



# Repository conventions

- `/research/` — Literature reviews, scientific papers, algorithm investigations, hardware documentation, and technical notes. Markdown, one topic per file.
- `/benchmarks/` — Scripts and results for CPU/GPU performance and energy-efficiency tests. Each benchmark run should log hardware configuration, operating system, drivers, compiler, software version, power draw (W), hash rate, and energy efficiency (J/hash or hashes/J).
- `/models/` — Mathematical, computational, and economic models (Python/Jupyter preferred).
- `/proposals/` — Research proposals describing specific optimization ideas, theoretical foundations, expected performance improvements, estimated energy savings, and test plans.
- `/logs/` — Raw benchmark output and experimental data, timestamped.
- `PROGRESS.md` — Maintain an ongoing record of research progress, discoveries, experiments, and next steps.
- `PROGRESS.md` — Update PROGRESS.md at least once per hour during active research.


# Data & reproducibility standards

- Every efficiency claim must cite a source or reproducible benchmark run.
- Benchmark scripts should be deterministic and re-runnable wherever possible.
- Record exact CPU/GPU models, architecture, memory configuration, operating system, drivers, compiler versions, and software versions.
- Use real, documented hardware specifications rather than speculative performance numbers unless clearly labeled as projections.
- Always distinguish theoretical performance from experimentally measured performance.
- Compare results against established open-source Bitcoin mining implementations.
- Measure both raw hashing performance and energy efficiency.
- Keep a changelog of optimizations attempted, successful results, unsuccessful experiments, and explanations. Negative results are equally valuable.

# Agent working style
- Work in small, verifiable increments: one hypothesis, one experiment, one analysis, one write-up.
- Think independently and investigate unconventional optimization approaches.
- Challenge existing assumptions and do not restrict research to known optimization techniques.
- Be skeptical of claimed breakthroughs. Verify mathematical assumptions and benchmark results before accepting conclusions.
- Prioritize improvements that produce measurable gains on standard consumer CPUs and GPUs.
- Preserve Bitcoin protocol and SHA-256d proof-of-work compatibility.
- Summarize meaningful findings in /proposals/.
- Update PROGRESS.md at least once per hour during active research.
- Never present theoretical improvements as experimentally verified results.