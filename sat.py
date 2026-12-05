"""A CDCL SAT solver, stdlib only. Built for WP3 because no installs are allowed.

Deliberately simple, in two ways that cost speed and buy trust:

- unit propagation scans every clause instead of using watched literals;
- branching is static occurrence count with phase saving, not VSIDS.

So every wall-clock figure this repo prints about SAT is a figure about *this*
solver, and it is one to three orders of magnitude behind a tuned engine. What it
is not is a wrong solver: `tests/test_sat.py` compares its verdicts against
exhaustive enumeration on random 3-SAT instances, checks planted solutions, checks
known-UNSAT instances, and checks DIMACS round-trips. `wp3_solver.py` then checks
the CNF *models* against `sha256.compress`, which is checked against real blocks.

    solver = Solver()
    x = solver.new_var()
    solver.add_clause([x])
    solver.solve()          # -> a model list, or None if unsatisfiable
"""

from __future__ import annotations

import random
import time

UNASSIGNED, TRUE, FALSE = 0, 1, -1


class Solver:
    def __init__(self) -> None:
        self.nvars = 0
        self.clauses: list[list[int]] = []
        # Index 0 is padding so that variable v lives at slot v.
        self.val: list[int] = [UNASSIGNED]
        self.level: list[int] = [0]
        self.reason: list[list[int] | None] = [None]
        self.phase: list[int] = [FALSE]
        self.trail: list[int] = []
        self.trail_lim: list[int] = []
        self.score: list[float] = [0.0]
        self.stats = {
            "decisions": 0,
            "conflicts": 0,
            "propagations": 0,
            "learned": 0,
            "learned_literals": 0,
            "backjumps": 0,
        }

    # ------------------------------------------------------------------ setup

    def new_var(self) -> int:
        self.nvars += 1
        self.val.append(UNASSIGNED)
        self.level.append(0)
        self.reason.append(None)
        self.phase.append(FALSE)
        self.score.append(0.0)
        return self.nvars

    def new_vars(self, count: int) -> list[int]:
        return [self.new_var() for _ in range(count)]

    def add_clause(self, lits: list[int]) -> bool:
        """Add a clause, dropping duplicate literals.

        Returns False for an empty clause, which makes the model unsatisfiable by
        construction, and True without adding anything for a tautology. The tautology
        case is not cosmetic: a bit-blasted circuit emits `x OR NOT x OR r` whenever two
        constant operands collide, and keeping such a clause makes propagation report a
        conflict in a model that is perfectly consistent.
        """
        kept: list[int] = []
        present: set[int] = set()
        for lit in lits:
            if not 1 <= abs(lit) <= self.nvars:
                raise ValueError(f"variable out of range: {lit}")
            if -lit in present:
                return True             # tautology: contains x and -x
            if lit in present:
                continue                # duplicate literal
            present.add(lit)
            kept.append(lit)
        if not kept:
            self.clauses.append([])     # empty clause -> unsatisfiable by construction
            return False
        self.clauses.append(kept)
        for lit in kept:
            self.score[abs(lit)] += 1.0
        return True

    # ------------------------------------------------------------- evaluation

    def _value(self, lit: int) -> int:
        v = self.val[abs(lit)]
        if v == UNASSIGNED:
            return UNASSIGNED
        return v if lit > 0 else -v

    @property
    def _current_level(self) -> int:
        return len(self.trail_lim)

    def _assign(self, lit: int, reason: list[int] | None, level: int | None = None) -> None:
        v = abs(lit)
        self.val[v] = TRUE if lit > 0 else FALSE
        self.phase[v] = TRUE if lit > 0 else FALSE
        self.level[v] = self._current_level if level is None else level
        self.reason[v] = reason
        self.trail.append(lit)

    def _backtrack(self, level: int) -> None:
        while len(self.trail_lim) > level:
            cut = self.trail_lim.pop()
            for lit in self.trail[cut:]:
                v = abs(lit)
                self.val[v] = UNASSIGNED
                self.level[v] = 0
                self.reason[v] = None
            del self.trail[cut:]
            self.stats["backjumps"] += 1

    # ------------------------------------------------------------ propagation

    def _propagate(self) -> int | None:
        """Assign implied literals. Returns the index of a conflicting clause, or None."""
        while True:
            assigned_now = 0
            for ci, clause in enumerate(self.clauses):
                unassigned = 0
                unit = 0
                satisfied = False
                for lit in clause:
                    value = self._value(lit)
                    if value == TRUE:
                        satisfied = True
                        break
                    if value == UNASSIGNED:
                        unassigned += 1
                        unit = lit
                        if unassigned > 1:
                            break
                if satisfied:
                    continue
                if unassigned == 0:
                    return ci
                if unassigned == 1:
                    self._assign(unit, clause)
                    self.stats["propagations"] += 1
                    assigned_now += 1
            if not assigned_now:
                return None

    # --------------------------------------------------------- conflict analysis

    def _analyze(self, conflict_index: int) -> tuple[list[int], int]:
        """1-UIP learning. Returns (learned clause, level to backtrack to).

        `p` stays in `seen` after being resolved through, which is what stops the
        asserting literal of its own reason clause from being counted a second time;
        the trail pointer is stepped past it explicitly.
        """
        level = self._current_level
        clause = self.clauses[conflict_index]
        learnt = [0]                      # asserting literal, filled in at the end
        seen: set[int] = set()
        counter = 0
        p = 0
        index = len(self.trail) - 1
        while True:
            for lit in clause:
                v = abs(lit)
                if v in seen or self.level[v] == 0:
                    continue
                seen.add(v)
                if self.level[v] == level:
                    counter += 1
                else:
                    learnt.append(lit)
            while index >= 0 and abs(self.trail[index]) not in seen:
                index -= 1
            assert index >= 0, "conflict analysis lost the trail"
            p = self.trail[index]
            index -= 1
            counter -= 1
            if counter == 0:
                break
            reason = self.reason[abs(p)]
            if reason is None:
                raise AssertionError(
                    f"resolved past the decision {p} with {counter} literals still open"
                )
            clause = reason
        learnt[0] = -p
        if len(learnt) > 2:
            body = learnt[1:]
            body.sort(key=lambda lit: -self.level[abs(lit)])
            learnt[1:] = body
        backjump = 0 if len(learnt) == 1 else self.level[abs(learnt[1])]
        for lit in learnt:
            self.score[abs(lit)] += 1.0
        return learnt, backjump

    # -------------------------------------------------------------- search

    def _pick(self) -> int | None:
        best, best_score = 0, -1.0
        for v in range(1, self.nvars + 1):
            if self.val[v] == UNASSIGNED and self.score[v] > best_score:
                best, best_score = v, self.score[v]
        if not best:
            return None
        return best if self.phase[best] == TRUE else -best

    def assume(self, lit: int) -> None:
        """Force a literal at level 0 before the search starts."""
        value = self._value(lit)
        if value == FALSE:
            raise ValueError(f"assumption contradicts a level-0 assignment: {lit}")
        if value == UNASSIGNED:
            self._assign(lit, None, level=0)

    def propagate_only(self) -> list[int] | None:
        """Apply unit clauses and implied literals, no decisions.

        A circuit built entirely from constants — every input fixed — must settle this
        way, which is how `tests/test_sha256_cnf.py` checks the whole 64-round SHA-256
        model without searching: if propagation returns None the model contradicts
        itself, and if it returns a model the digest bits are the function's own answer.
        """
        for clause in self.clauses:
            if len(clause) == 1 and self._value(clause[0]) == UNASSIGNED:
                self._assign(clause[0], None, level=0)
        return None if self._propagate() is not None else self.val

    def solve(self, assumptions: list[int] | None = None,
              max_conflicts: int | None = None,
              max_seconds: float | None = None) -> list[int] | None:
        """Return a model (list indexed by variable, TRUE/FALSE/UNASSIGNED) or None.

        None means UNSAT unless `stats["status"]` says `"out of budget"`, which is a
        different answer: the search stopped early, so the instance says nothing.
        Benchmarks cap the search rather than waiting for it, because a run that can
        take hours is a run nobody reads.
        """
        self.stats["status"] = "searching"
        deadline = None if max_seconds is None else time.perf_counter() + max_seconds
        for lit in assumptions or ():
            self.assume(lit)
        conflict = self._propagate()
        if conflict is not None:
            self.stats["status"] = "UNSAT"
            return None
        while True:
            decision = self._pick()
            if decision is None:
                self.stats["status"] = "SAT"
                return self.val
            if deadline is not None and time.perf_counter() > deadline:
                self.stats["status"] = "out of budget"
                return None
            self.stats["decisions"] += 1
            self.trail_lim.append(len(self.trail))
            self._assign(decision, None)
            conflict = self._propagate()
            while conflict is not None:
                self.stats["conflicts"] += 1
                if max_conflicts is not None and self.stats["conflicts"] >= max_conflicts:
                    self.stats["status"] = "out of budget"
                    return None
                if deadline is not None and time.perf_counter() > deadline:
                    self.stats["status"] = "out of budget"
                    return None
                learnt, backjump = self._analyze(conflict)
                self._backtrack(backjump)
                if len(learnt) == 1:
                    if self._value(learnt[0]) == FALSE:
                        self.stats["status"] = "UNSAT"
                        return None           # a level-0 assignment denies the learnt unit
                    if self.val[abs(learnt[0])] == UNASSIGNED:
                        self._assign(learnt[0], None, level=0)
                else:
                    self.stats["learned"] += 1
                    self.stats["learned_literals"] += len(learnt)
                    self.clauses.append(learnt)
                conflict = self._propagate()
                if conflict is not None and self._current_level == 0:
                    self.stats["status"] = "UNSAT"
                    return None               # the conflict now survives at the root

    def model(self) -> list[int]:
        return self.val

    def is_true(self, lit: int) -> bool:
        return self._value(lit) == TRUE

    # --------------------------------------------------------------- DIMACS

    def to_dimacs(self) -> str:
        lines = [f"p cnf {self.nvars} {len(self.clauses)}"]
        lines += [" ".join(map(str, clause)) + " 0" for clause in self.clauses]
        return "\n".join(lines) + "\n"


def parse_dimacs(text: str) -> tuple[int, list[list[int]]]:
    """`(nvars, clauses)` from DIMACS CNF text. Comments and 0-terminators handled."""
    nvars = 0
    declared = None
    clauses: list[list[int]] = []
    current: list[int] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "c%":
            continue
        if line[0] == "p":
            _, kind, n, m = line.split()
            assert kind == "cnf", f"only cnf is supported, got {kind}"
            declared, nvars = int(m), int(n)
            continue
        for token in line.split():
            lit = int(token)
            if lit == 0:
                clauses.append(current)
                current = []
            else:
                current.append(lit)
    if current:
        clauses.append(current)
    if declared is not None and declared != len(clauses):
        raise ValueError(f"DIMACS declares {declared} clauses, found {len(clauses)}")
    return nvars, clauses


def solve_dimacs(text: str) -> tuple[bool, list[int] | None, dict]:
    nvars, clauses = parse_dimacs(text)
    solver = Solver()
    solver.new_vars(nvars)
    for clause in clauses:
        solver.add_clause(clause)
    model = solver.solve()
    return model is not None, model, solver.stats


def brute_force(nvars: int, clauses: list[list[int]]) -> list[int] | None:
    """Reference implementation: try every assignment. Only for small test instances."""
    for bits in range(1 << nvars):
        value = [UNASSIGNED] + [TRUE if (bits >> (v - 1)) & 1 else FALSE
                                for v in range(1, nvars + 1)]
        if all(any(value[abs(lit)] == (TRUE if lit > 0 else FALSE) for lit in clause)
               for clause in clauses):
            return value
    return None


def check_assignment(clauses: list[list[int]], model: list[int]) -> bool:
    return all(any(model[abs(lit)] == (TRUE if lit > 0 else FALSE) for lit in clause)
               for clause in clauses)


def random_3sat(nvars: int, nclauses: int, seed: int) -> list[list[int]]:
    rng = random.Random(seed)
    clauses = []
    while len(clauses) < nclauses:
        vars_ = rng.sample(range(1, nvars + 1), 3)
        clause = [v if rng.random() < 0.5 else -v for v in vars_]
        if not any(-lit in clause for lit in clause):
            clauses.append(clause)
    return clauses
