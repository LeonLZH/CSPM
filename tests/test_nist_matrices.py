import unittest

from cspm.risk.nist_matrices import final_risk, overall_likelihood
from cspm.risk.nist_scales import Rating, Scale, describe_rating


# Row and column ordering as printed in NIST SP 800-30 Rev. 1, pp. G-3 and I-1.
_ROWS = (Rating.VERY_HIGH, Rating.HIGH, Rating.MODERATE, Rating.LOW, Rating.VERY_LOW)
_COLUMNS = (Rating.VERY_LOW, Rating.LOW, Rating.MODERATE, Rating.HIGH, Rating.VERY_HIGH)


class MatrixTests(unittest.TestCase):
    def test_g5_all_25_cells(self):
        expected = (
            ("Low", "Moderate", "High", "Very High", "Very High"),
            ("Low", "Moderate", "Moderate", "High", "Very High"),
            ("Low", "Low", "Moderate", "Moderate", "High"),
            ("Very Low", "Low", "Low", "Moderate", "Moderate"),
            ("Very Low", "Very Low", "Low", "Low", "Low"),
        )
        for initiation, row in zip(_ROWS, expected, strict=True):
            for adverse, rating in zip(_COLUMNS, row, strict=True):
                with self.subTest(initiation=initiation, adverse=adverse):
                    self.assertIs(overall_likelihood(initiation, adverse), Rating(rating))

    def test_i2_all_25_cells(self):
        expected = (
            ("Very Low", "Low", "Moderate", "High", "Very High"),
            ("Very Low", "Low", "Moderate", "High", "Very High"),
            ("Very Low", "Low", "Moderate", "Moderate", "High"),
            ("Very Low", "Low", "Low", "Low", "Moderate"),
            ("Very Low", "Very Low", "Very Low", "Low", "Low"),
        )
        for likelihood, row in zip(_ROWS, expected, strict=True):
            for impact, rating in zip(_COLUMNS, row, strict=True):
                with self.subTest(likelihood=likelihood, impact=impact):
                    self.assertIs(final_risk(likelihood, impact), Rating(rating))

    def test_matrix_inputs_must_be_ratings(self):
        for lookup in (overall_likelihood, final_risk):
            for invalid in (None, "Low", 2, True):
                with self.subTest(lookup=lookup.__name__, invalid=invalid):
                    with self.assertRaises(TypeError):
                        lookup(invalid, Rating.LOW)
                    with self.assertRaises(TypeError):
                        lookup(Rating.LOW, invalid)


class ScaleTests(unittest.TestCase):
    def test_published_anchors(self):
        anchors = (((0, 4), 0), ((5, 20), 2), ((21, 79), 5), ((80, 95), 8), ((96, 100), 10))
        scales = (
            Scale.INITIATION,
            Scale.OCCURRENCE,
            Scale.ADVERSE_IMPACT_LIKELIHOOD,
            Scale.IMPACT_MAGNITUDE,
            Scale.RISK_LEVEL,
        )
        for scale in scales:
            for rating, (bounds, representative_value) in zip(_COLUMNS, anchors, strict=True):
                with self.subTest(scale=scale, rating=rating):
                    entry = describe_rating(scale, rating)
                    self.assertIs(entry.rating, rating)
                    self.assertEqual(entry.semi_quantitative_range, bounds)
                    self.assertEqual(entry.representative_value, representative_value)
                    self.assertTrue(entry.description)

    def test_scale_descriptions_use_relevant_criteria(self):
        self.assertIn("adversary", describe_rating(Scale.INITIATION, Rating.HIGH).description)
        self.assertIn("10 to 100", describe_rating(Scale.OCCURRENCE, Rating.HIGH).description)
        self.assertIn("If the event happens", describe_rating(Scale.ADVERSE_IMPACT_LIKELIHOOD, Rating.LOW).description)
        self.assertIn("serious harm", describe_rating(Scale.IMPACT_MAGNITUDE, Rating.MODERATE).description)
        self.assertIn("negligible harm", describe_rating(Scale.RISK_LEVEL, Rating.VERY_LOW).description)

    def test_invalid_scale_inputs(self):
        with self.assertRaises(TypeError):
            describe_rating("G-2", Rating.LOW)
        with self.assertRaises(TypeError):
            describe_rating(Scale.INITIATION, None)
        for matrix in (Scale.OVERALL_LIKELIHOOD, Scale.RISK_DETERMINATION):
            with self.subTest(matrix=matrix):
                with self.assertRaises(ValueError):
                    describe_rating(matrix, Rating.LOW)
