"""Validation of the self-written CDCL solver before any number derived from it is quoted.

The point of this file is the brute-force comparison: on every small random instance
the solver's SAT/UNSAT verdict must equal exhaustive enumeration's. A solver that is
99% right is worse than useless here, because the WP3 result would be a wrong number
printed with confidence.
"""

from __future__ import annotations

import random
import unittest

from models.sat import (
    FALSE,
    TRUE,
    Solver,
    brute_force,
    check_assignment,
    parse_dimacs,
    random_3sat,
    solve_dimacs,
)


def build(nvars: int, clauses: list[list[int]], assumptions: list[int] | None = None):
    solver = Solver()
    solver.new_vars(nvars)
    for clause in clauses:
        solver.add_clause(clause)
    return solver, solver.solve(assumptions)


class TestTinyInstances(unittest.TestCase):
    def test_single_unit_clause(self):
        solver, model = build(1, [[1]])
        self.assertIsNotNone(model)
        self.assertEqual(model[1], TRUE)

    def test_empty_clause_is_unsat(self):
        _, model = build(2, [[], [1, 2]])
        self.assertIsNone(model)

    def test_unit_propagation_chain(self):
        clauses = [[1], [-1, 2], [-2, 3], [-3, 4]]
        solver, model = build(4, clauses)
        self.assertIsNotNone(model)
        self.assertEqual([model[v] for v in (1, 2, 3, 4)], [TRUE] * 4)
        self.assertEqual(solver.stats["decisions"], 0)

    def test_chain_against_a_denial(self):
        _, model = build(4, [[1], [-1, 2], [-2, 3], [-3, 4], [-4]])
        self.assertIsNone(model)

    def test_two_forced_values_conflict(self):
        _, model = build(3, [[1], [-1], [2, 3]])
        self.assertIsNone(model)

    def test_assumption_restrictes_the_solution(self):
        # These three clauses have exactly one solution, 1=true and 2=true, so an
        # assumption is allowed to cut it off: the solver must report UNSAT rather
        # than quietly ignore the assumption. All four assumptions are exercised so
        # both branches are covered.
        clauses = [[1, 2], [-1, 2], [1, -2]]
        for assumption, consistent in ((1, True), (2, True), (-1, False), (-2, False)):
            solver = Solver()
            solver.new_vars(2)
            for clause in clauses:
                solver.add_clause(clause)
            model = solver.solve(assumptions=[assumption])
            if not consistent:
                self.assertIsNone(
                    model, f"assumption {assumption} cuts off the only solution"
                )
                continue
            self.assertIsNotNone(model, f"assumption {assumption} is consistent")
            var = abs(assumption)
            self.assertEqual(model[var], TRUE if assumption > 0 else FALSE)
            self.assertTrue(check_assignment(clauses, model))

    def test_assumption_contradicting_a_unit_is_unsat(self):
        solver = Solver()
        solver.new_vars(1)
        solver.add_clause([1])
        self.assertIsNone(solver.solve(assumptions=[-1]))
        solver = Solver()
        solver.new_vars(1)
        solver.add_clause([1])
        solver.solve()
        with self.assertRaises(ValueError):
            solver.assume(-1)

    def test_tautology_and_duplicate_literals(self):
        # A tautology must not be stored at all: kept, it can be read as a conflict by
        # propagation, which is how a constant-fed circuit looked self-contradictory.
        solver = Solver()
        x, y = solver.new_vars(2)
        solver.add_clause([x, -x, y])
        solver.add_clause([y, y, -y])
        self.assertEqual(solver.clauses, [], "tautologies were stored instead of skipped")
        solver.add_clause([x, x, -y])
        self.assertEqual(solver.clauses, [[1, -2]], "duplicates were not collapsed")
        self.assertIsNotNone(solver.solve())

    def test_tautology_detection_survives_a_constant_anchor(self):
        # The shape a bit-blasted adder emits: two constant operands colliding in a gate.
        solver = Solver()
        anchor = solver.new_var()
        solver.add_clause([anchor])
        r = solver.new_var()
        self.assertTrue(solver.add_clause([-anchor, anchor, r]))
        self.assertEqual(solver.clauses, [[1]], "the colliding gate clause was stored")
        self.assertIsNotNone(solver.propagate_only())


class TestAgainstBruteForce(unittest.TestCase):
    """The load-bearing test: verdicts must match exhaustive enumeration."""

    def test_random_3sat_verdicts(self):
        checked = solved = 0
        for nvars in (3, 4, 5, 6, 7, 8):
            for ratio in (2, 3, 4, 5, 6):
                for seed in range(6):
                    clauses = random_3sat(nvars, ratio * nvars, seed + 100 * nvars)
                    solver, model = build(nvars, clauses)
                    reference = brute_force(nvars, clauses)
                    checked += 1
                    self.assertEqual(
                        model is not None, reference is not None,
                        f"verdict mismatch nvars={nvars} ratio={ratio} seed={seed}",
                    )
                    if model is not None:
                        solved += 1
                        self.assertTrue(
                            check_assignment(clauses, model),
                            f"model does not satisfy the instance: {nvars} {ratio} {seed}",
                        )
        self.assertGreater(checked, 100)
        # A sweep across this ratio range must contain both verdicts, or the test
        # above would prove nothing about the UNSAT branch.
        self.assertGreater(solved, 0)
        self.assertLess(solved, checked)

    def test_planted_solution_is_found(self):
        for seed in range(12):
            nvars = 9
            rng = random.Random(seed)
            planted = [TRUE if rng.random() < 0.5 else FALSE for _ in range(nvars)]
            planted = [0] + planted
            clauses: list[list[int]] = []
            while len(clauses) < 24:
                vars_ = rng.sample(range(1, nvars + 1), 3)
                clause = [v if rng.random() < 0.5 else -v for v in vars_]
                if any(planned == (TRUE if lit > 0 else FALSE)
                       for planned, lit in zip(planted, clause)):
                    clauses.append(clause)
            solver, model = build(nvars, clauses)
            self.assertIsNotNone(model, f"planted instance reported UNSAT (seed {seed})")
            self.assertTrue(check_assignment(clauses, model))

    def test_pigeonhole_is_unsat(self):
        # 3 pigeons, 2 holes.
        pigeons = [(p, h) for p in range(3) for h in range(2)]
        index = {pair: i + 1 for i, pair in enumerate(pigeons)}
        clauses = [[index[(p, 0)], index[(p, 1)]] for p in range(3)]
        for p in range(3):
            clauses.append([-index[(p, 0)], -index[(p, 1)]])
        for h in range(2):
            for a, b in [(0, 1), (0, 2), (1, 2)]:
                clauses.append([-index[(a, h)], -index[(b, h)]])
        self.assertEqual(len(clauses), 3 + 3 + 6)
        _, model = build(len(pigeons), clauses)
        self.assertIsNone(model)

    def test_learned_clauses_do_not_break_a_second_solution_search(self):
        clauses = [[1, 2, 3], [-1, 2], [-2, 3], [1, -3], [3]]
        solver, model = build(3, clauses)
        self.assertIsNotNone(model)
        self.assertTrue(check_assignment(solver.clauses, model))


class TestDimacs(unittest.TestCase):
    def test_round_trip(self):
        clauses = [[1, -2, 3], [-1, 2], [2, -3], [-2, -3, 1]]
        solver = Solver()
        solver.new_vars(3)
        for clause in clauses:
            solver.add_clause(clause)
        text = solver.to_dimacs()
        self.assertTrue(text.startswith("p cnf 3 4"))
        nvars, parsed = parse_dimacs(text)
        self.assertEqual(nvars, 3)
        self.assertEqual(parsed, clauses)

    def test_parse_handles_comments_and_wrapping(self):
        text = "c a comment\np cnf 2 2\n1 -2 0\n2\n0\n"
        nvars, clauses = parse_dimacs(text)
        self.assertEqual((nvars, clauses), (2, [[1, -2], [2]]))

    def test_declared_clause_count_mismatch_raises(self):
        with self.assertRaises(ValueError):
            parse_dimacs("p cnf 2 5\n1 0\n")

    def test_solve_dimacs_agrees_with_direct_use(self):
        text = "p cnf 2 2\n1 2 0\n-1 2 0\n"
        satisfiable, model, stats = solve_dimacs(text)
        self.assertTrue(satisfiable)
        self.assertEqual(model[2], TRUE)
        self.assertGreaterEqual(stats["decisions"], 1)


class TestClauseLearningIsUsed(unittest.TestCase):
    """A CDCL solver that never learns is just DPLL; check the machinery runs."""

    def test_some_instance_produces_learnt_clauses(self):
        learned_any = False
        for seed in range(20):
            clauses = random_3sat(12, 60, seed)
            solver, _ = build(12, clauses)
            if solver.stats["learned"]:
                learned_any = True
                break
        self.assertTrue(learned_any)

    def test_backjumping_terminates_a_hard_instance(self):
        # Ratio 5 at 14 variables sits near the phase transition for this generator.
        clauses = random_3sat(14, 70, 7)
        solver, model = build(14, clauses)
        self.assertEqual(model is not None, brute_force(14, clauses) is not None)
        self.assertLess(solver.stats["decisions"], 1 << 14)
        self.assertNotEqual(solver.stats["backjumps"], 0)


class TestSearchBudget(unittest.TestCase):
    """A capped search that gives up must not be reported as a proof of UNSAT.

    `wp3_solver.py` prints both kinds of None, and a reader cannot tell them apart
    from the verdict alone; the status field is the only thing that separates
    "the instance has no solution" from "my solver ran out of budget".
    """

    @staticmethod
    def _pigeonhole() -> list[list[int]]:
        # 3 pigeons, 2 holes: UNSAT, and not provable by propagation alone.
        pigeons = [(p, h) for p in range(3) for h in range(2)]
        index = {pair: i + 1 for i, pair in enumerate(pigeons)}
        clauses = [[index[(p, 0)], index[(p, 1)]] for p in range(3)]
        for p in range(3):
            clauses.append([-index[(p, 0)], -index[(p, 1)]])
        for h in range(2):
            for a, b in [(0, 1), (0, 2), (1, 2)]:
                clauses.append([-index[(a, h)], -index[(b, h)]])
        return clauses

    def test_uncapped_pigeonhole_is_proved_unsat(self):
        solver = Solver()
        solver.new_vars(6)
        for clause in self._pigeonhole():
            solver.add_clause(clause)
        self.assertIsNone(solver.solve())
        self.assertEqual(solver.stats["status"], "UNSAT")
        self.assertGreater(solver.stats["conflicts"], 0)

    def test_conflict_cap_reports_giving_up_not_unsat(self):
        solver = Solver()
        solver.new_vars(6)
        for clause in self._pigeonhole():
            solver.add_clause(clause)
        self.assertIsNone(solver.solve(max_conflicts=1))
        self.assertEqual(solver.stats["status"], "out of budget")

    def test_second_search_on_a_fresh_solver_is_not_capped(self):
        solver = Solver()
        solver.new_vars(6)
        for clause in self._pigeonhole():
            solver.add_clause(clause)
        solver.solve(max_conflicts=1)
        self.assertIsNone(solver.solve())
        self.assertEqual(solver.stats["status"], "UNSAT")

    def test_sat_verdict_is_labelled(self):
        solver = Solver()
        x, y = solver.new_vars(2)
        solver.add_clause([x, y])
        self.assertIsNotNone(solver.solve())
        self.assertEqual(solver.stats["status"], "SAT")

    def test_root_contradiction_before_any_decision_is_unsat_not_timeout(self):
        solver = Solver()
        x = solver.new_var()
        solver.add_clause([x])
        solver.add_clause([-x])
        self.assertIsNone(solver.solve(max_seconds=0.0))
        self.assertEqual(solver.stats["status"], "UNSAT")


class TestValueHelpers(unittest.TestCase):
    def test_value_reads_negation(self):
        solver = Solver()
        x = solver.new_var()
        self.assertEqual(solver._value(x), 0)
        solver.add_clause([x])
        solver.solve()
        self.assertTrue(solver.is_true(x))
        self.assertFalse(solver.is_true(-x))
        self.assertEqual(solver._value(-x), FALSE)


if __name__ == "__main__":
    unittest.main()
