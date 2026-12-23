"""Qualitative scales and semi-quantitative anchors from NIST SP 800-30 Rev. 1."""

from dataclasses import dataclass
from enum import StrEnum


NIST_METHODOLOGY = "NIST SP 800-30 Revision 1"
NIST_REFERENCE = "https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-30r1.pdf"


class Rating(StrEnum):
    VERY_LOW = "Very Low"
    LOW = "Low"
    MODERATE = "Moderate"
    HIGH = "High"
    VERY_HIGH = "Very High"


class Scale(StrEnum):
    INITIATION = "G-2"
    OCCURRENCE = "G-3"
    ADVERSE_IMPACT_LIKELIHOOD = "G-4"
    OVERALL_LIKELIHOOD = "G-5"
    IMPACT_MAGNITUDE = "H-3"
    RISK_DETERMINATION = "I-2"
    RISK_LEVEL = "I-3"


@dataclass(frozen=True)
class ScaleEntry:
    rating: Rating
    semi_quantitative_range: tuple[int, int]
    representative_value: int
    description: str


_ANCHORS = {
    Rating.VERY_LOW: ((0, 4), 0),
    Rating.LOW: ((5, 20), 2),
    Rating.MODERATE: ((21, 79), 5),
    Rating.HIGH: ((80, 95), 8),
    Rating.VERY_HIGH: ((96, 100), 10),
}

_LIKELIHOOD_DESCRIPTIONS = {
    Rating.VERY_LOW: "highly unlikely",
    Rating.LOW: "unlikely",
    Rating.MODERATE: "somewhat likely",
    Rating.HIGH: "highly likely",
    Rating.VERY_HIGH: "almost certain",
}

_OCCURRENCE_FREQUENCIES = {
    Rating.VERY_LOW: "fewer than one occurrence per decade",
    Rating.LOW: "less often than yearly but more often than once per decade",
    Rating.MODERATE: "1 to 10 occurrences per year",
    Rating.HIGH: "10 to 100 occurrences per year",
    Rating.VERY_HIGH: "more than 100 occurrences per year",
}

_HARM_DESCRIPTIONS = {
    Rating.VERY_LOW: "negligible harm",
    Rating.LOW: "limited harm",
    Rating.MODERATE: "serious harm",
    Rating.HIGH: "severe or catastrophic harm",
    Rating.VERY_HIGH: "multiple severe or catastrophic adverse effects",
}


def describe_rating(scale: Scale, rating: Rating) -> ScaleEntry:
    """Describe a source scale rating. Numeric anchors serve as reference values."""
    if not isinstance(scale, Scale) or not isinstance(rating, Rating):
        raise TypeError("scale must be a Scale and rating must be a Rating")

    likelihood = _LIKELIHOOD_DESCRIPTIONS[rating]
    if scale is Scale.INITIATION:
        description = f"The adversary is {likelihood} to initiate the event."
    elif scale is Scale.OCCURRENCE:
        frequency = _OCCURRENCE_FREQUENCIES[rating]
        description = f"The event is {likelihood} to occur. Frequency guide: {frequency}."
    elif scale is Scale.ADVERSE_IMPACT_LIKELIHOOD:
        description = f"If the event happens, adverse effects are {likelihood} to follow."
    elif scale in (Scale.IMPACT_MAGNITUDE, Scale.RISK_LEVEL):
        description = f"The threat event could lead to {_HARM_DESCRIPTIONS[rating]}."
    else:
        raise ValueError(f"Table {scale} is a lookup matrix. Select an input or output scale.")

    bounds, representative_value = _ANCHORS[rating]
    return ScaleEntry(rating, bounds, representative_value, description)
