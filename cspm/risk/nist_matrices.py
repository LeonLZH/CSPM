"""Qualitative lookups for NIST SP 800-30 Rev. 1 Tables G-5 and I-2."""

from .nist_scales import Rating


# Rows and columns both run from Very Low to Very High. The publication prints
# rows in the opposite order. I-2 is asymmetric, so preserve its row and column meanings.
VERY_LOW, LOW, MODERATE, HIGH, VERY_HIGH = tuple(Rating)
_INDEX = {rating: index for index, rating in enumerate(Rating)}

_G5 = (
    (VERY_LOW, VERY_LOW, LOW, LOW, LOW),
    (VERY_LOW, LOW, LOW, MODERATE, MODERATE),
    (LOW, LOW, MODERATE, MODERATE, HIGH),
    (LOW, MODERATE, MODERATE, HIGH, VERY_HIGH),
    (LOW, MODERATE, HIGH, VERY_HIGH, VERY_HIGH),
)

_I2 = (
    (VERY_LOW, VERY_LOW, VERY_LOW, LOW, LOW),
    (VERY_LOW, LOW, LOW, LOW, MODERATE),
    (VERY_LOW, LOW, MODERATE, MODERATE, HIGH),
    (VERY_LOW, LOW, MODERATE, HIGH, VERY_HIGH),
    (VERY_LOW, LOW, MODERATE, HIGH, VERY_HIGH),
)


def _lookup(matrix: tuple[tuple[Rating, ...], ...], row: Rating, column: Rating) -> Rating:
    if not isinstance(row, Rating) or not isinstance(column, Rating):
        raise TypeError("Both matrix inputs must be Rating values")
    return matrix[_INDEX[row]][_INDEX[column]]


def overall_likelihood(event_likelihood: Rating, adverse_impact_likelihood: Rating) -> Rating:
    """G-5 combines initiation or occurrence with conditional adverse impact."""
    return _lookup(_G5, event_likelihood, adverse_impact_likelihood)


def final_risk(overall_likelihood: Rating, impact_magnitude: Rating) -> Rating:
    """I-2 combines overall likelihood with impact magnitude."""
    return _lookup(_I2, overall_likelihood, impact_magnitude)
