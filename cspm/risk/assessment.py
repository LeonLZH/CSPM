"""Assess a documented threat scenario independently of the scanner and database."""

from dataclasses import asdict, dataclass
from enum import StrEnum

from .nist_matrices import final_risk, overall_likelihood
from .nist_scales import NIST_METHODOLOGY, NIST_REFERENCE, Rating, Scale


class ThreatType(StrEnum):
    ADVERSARIAL = "ADVERSARIAL"
    NON_ADVERSARIAL = "NON_ADVERSARIAL"


class AssessmentStatus(StrEnum):
    COMPLETE = "COMPLETE"
    MANUAL_REVIEW = "MANUAL_REVIEW"


def _require_text(value: str, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be nonblank text")


def _require_tuple(items: tuple, item_type: type, field: str) -> None:
    if not isinstance(items, tuple) or any(not isinstance(item, item_type) for item in items):
        raise TypeError(f"{field} must be a tuple of {item_type.__name__} values")
    if item_type is str:
        for item in items:
            _require_text(item, field)


@dataclass(frozen=True)
class ThreatScenario:
    threat_type: ThreatType
    threat_source: str
    threat_event: str
    predisposing_condition: str
    potential_consequences: str
    existing_protections: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.threat_type, ThreatType):
            raise TypeError("threat_type must be a ThreatType")
        _require_text(self.threat_source, "threat_source")
        _require_text(self.threat_event, "threat_event")
        _require_text(self.predisposing_condition, "predisposing_condition")
        _require_text(self.potential_consequences, "potential_consequences")
        _require_tuple(self.existing_protections, str, "existing_protections")


@dataclass(frozen=True)
class Evidence:
    source: str
    observation: str

    def __post_init__(self) -> None:
        _require_text(self.source, "evidence source")
        _require_text(self.observation, "evidence observation")


@dataclass(frozen=True)
class Assumption:
    statement: str
    required_for_rating: bool = True

    def __post_init__(self) -> None:
        _require_text(self.statement, "assumption statement")
        if not isinstance(self.required_for_rating, bool):
            raise TypeError("required_for_rating must be a bool")


@dataclass(frozen=True)
class JustifiedRating:
    rating: Rating
    justification: str

    def __post_init__(self) -> None:
        if not isinstance(self.rating, Rating):
            raise TypeError("rating must be a Rating")
        _require_text(self.justification, "rating justification")


@dataclass(frozen=True)
class AssessmentInput:
    """The caller documents judgments, gaps in essential evidence, and other limits."""

    scenario: ThreatScenario
    event_likelihood: JustifiedRating | None = None
    adverse_impact_likelihood: JustifiedRating | None = None
    impact_magnitude: JustifiedRating | None = None
    observed_evidence: tuple[Evidence, ...] = ()
    assumptions: tuple[Assumption, ...] = ()
    evidence_gaps: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.scenario, ThreatScenario):
            raise TypeError("scenario must be a ThreatScenario")
        for field in ("event_likelihood", "adverse_impact_likelihood", "impact_magnitude"):
            value = getattr(self, field)
            if value is not None and not isinstance(value, JustifiedRating):
                raise TypeError(f"{field} must be a JustifiedRating or None")
        _require_tuple(self.observed_evidence, Evidence, "observed_evidence")
        _require_tuple(self.assumptions, Assumption, "assumptions")
        _require_tuple(self.evidence_gaps, str, "evidence_gaps")
        _require_tuple(self.limitations, str, "limitations")


@dataclass(frozen=True)
class AssessmentResult:
    inputs: AssessmentInput
    status: AssessmentStatus
    overall_likelihood: Rating | None
    final_risk: Rating | None
    review_reasons: tuple[str, ...] = ()

    @property
    def event_likelihood_scale(self) -> Scale:
        if self.inputs.scenario.threat_type is ThreatType.ADVERSARIAL:
            return Scale.INITIATION
        return Scale.OCCURRENCE

    def to_dict(self) -> dict:
        """Return a structured record suitable for JSON serialization."""
        record = asdict(self)
        record["methodology"] = NIST_METHODOLOGY
        record["reference"] = NIST_REFERENCE
        record["tables"] = {
            "event_likelihood": self.event_likelihood_scale,
            "adverse_impact_likelihood": Scale.ADVERSE_IMPACT_LIKELIHOOD,
            "overall_likelihood": Scale.OVERALL_LIKELIHOOD,
            "impact_magnitude": Scale.IMPACT_MAGNITUDE,
            "final_risk": Scale.RISK_DETERMINATION,
        }
        return record


def assess(inputs: AssessmentInput) -> AssessmentResult:
    """Apply the published matrices when documented inputs are complete."""
    if not isinstance(inputs, AssessmentInput):
        raise TypeError("inputs must be an AssessmentInput")

    event = inputs.event_likelihood
    adverse = inputs.adverse_impact_likelihood
    impact = inputs.impact_magnitude
    reasons = [f"Missing essential evidence: {gap}" for gap in inputs.evidence_gaps]
    reasons.extend(
        f"Unverified assumption required for rating: {assumption.statement}"
        for assumption in inputs.assumptions
        if assumption.required_for_rating
    )
    if not inputs.observed_evidence:
        reasons.append("No observed evidence was supplied.")

    if event is not None and adverse is not None and impact is not None and not reasons:
        overall = overall_likelihood(event.rating, adverse.rating)
        risk = final_risk(overall, impact.rating)
        return AssessmentResult(inputs, AssessmentStatus.COMPLETE, overall, risk)

    if event is None:
        reasons.append("Threat event likelihood is missing.")
    if adverse is None:
        reasons.append("Adverse-impact likelihood is missing.")
    if impact is None:
        reasons.append("Impact magnitude is missing.")

    return AssessmentResult(inputs, AssessmentStatus.MANUAL_REVIEW, None, None, tuple(reasons))
