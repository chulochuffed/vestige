import math
import unittest

from vestige import algorithm, config

DAY = algorithm.DAY
CFG = config.DEFAULTS


def ev(day, positive, method="nmap-connect", tag=None):
    return algorithm.Event(day * DAY, positive, method, 0, tag or f"{day}{positive}{method}")


class FilterTests(unittest.TestCase):
    def belief(self, events, as_of=0.0, half_life=14):
        return algorithm.evaluate(events, half_life, as_of * DAY, CFG)

    def test_no_evidence_is_the_prior(self):
        belief = self.belief([])
        self.assertEqual(belief.probability, 0.5)
        self.assertEqual(algorithm.status(belief, CFG), "unobserved")

    def test_single_observation_matches_bayes(self):
        m = CFG["methods"]["nmap-connect"]
        expected = m["tpr"] / (m["tpr"] + m["fpr"])
        self.assertAlmostEqual(self.belief([ev(0, True)]).probability, expected)

    def test_half_life_halves_distance_to_prior(self):
        now = self.belief([ev(0, True)], 0).probability
        later = self.belief([ev(0, True)], 14).probability
        self.assertAlmostEqual(later - 0.5, (now - 0.5) / 2)

    def test_decayed_claim_is_stale_not_refuted(self):
        belief = self.belief([ev(0, True)], 30)
        self.assertEqual(algorithm.status(belief, CFG), "stale")
        self.assertGreater(belief.probability, 0.5)

    def test_later_absence_refutes(self):
        belief = self.belief([ev(0, True), ev(14, False)], 14)
        self.assertEqual(algorithm.status(belief, CFG), "refuted")

    def test_immediate_contradiction_is_contested(self):
        belief = self.belief([ev(0, True), ev(0.001, False)], 0.001)
        self.assertEqual(algorithm.status(belief, CFG), "contested")
        self.assertGreater(belief.conflict, 0.5)

    def test_repeat_from_same_family_counts_less(self):
        once = self.belief([ev(0, False)], 0.01).probability
        repeat = self.belief([ev(0, False), ev(0.01, False, tag="b")], 0.01)
        other = self.belief([ev(0, False), ev(0.01, False, "manual")], 0.01)
        self.assertLess(abs(repeat.trail[1].weight), abs(repeat.trail[0].weight) * 0.2)
        self.assertLess(other.probability, repeat.probability)
        self.assertLess(repeat.probability, once)

    def test_discount_fades_with_time(self):
        self.assertAlmostEqual(algorithm.discount(0, 0.9, 1), 0.1)
        self.assertGreater(algorithm.discount(10, 0.9, 1), 0.999)

    def test_order_of_input_is_irrelevant(self):
        events = [ev(0, True), ev(3, False), ev(9, True, "nmap-syn")]
        self.assertEqual(self.belief(events, 10).probability,
                         self.belief(events[::-1], 10).probability)

    def test_future_evidence_is_ignored(self):
        self.assertEqual(self.belief([ev(5, True)], 1).probability, 0.5)

    def test_entropy_and_gain(self):
        method = CFG["methods"]["curl"]
        self.assertEqual(algorithm.entropy(0.5), 1.0)
        self.assertEqual(algorithm.entropy(0), 0.0)
        self.assertGreater(algorithm.expected_gain(0.5, method),
                           algorithm.expected_gain(0.98, method))
        self.assertAlmostEqual(algorithm.expected_gain(0.5, method, 0, 0), 0.0)

    def test_update_is_reversible(self):
        llr = math.log(20)
        self.assertAlmostEqual(algorithm.update(algorithm.update(0.3, llr), -llr), 0.3)


if __name__ == "__main__":
    unittest.main()
