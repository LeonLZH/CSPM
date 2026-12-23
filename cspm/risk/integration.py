"""Connect failed CIS observations to documented NIST assessments."""

from copy import deepcopy

from cspm.rules.registry import REGISTRY

from .assessment import (
    AssessmentInput, Assumption, Evidence, JustifiedRating, ThreatScenario, ThreatType, assess,
)
from .nist_scales import Rating


_FACTOR_EVIDENCE = {
    "event_likelihood": ("threat_context",),
    "adverse_impact_likelihood": ("access_and_protections",),
    "impact_magnitude": ("impact_context",),
}
_MFA_ASSUMPTION = Assumption(
    "An actor obtaining the user's password is hypothetical. The MFA finding does not establish compromise.",
    required_for_rating=False,
)
_MFA_LIMITATION = (
    "IAM group names, policy attachments and inline-policy names do not establish effective permissions. "
    "Asset criticality and data sensitivity require their own evidence when they affect the scenario."
)


def _object(value, name, allowed):
    if not isinstance(value, dict) or value.keys() - set(allowed):
        raise ValueError(f"{name} must be an object with fields drawn from {', '.join(allowed)}.")
    return value


def _text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be nonblank text.")
    return value.strip()


def _list(value, name):
    if not isinstance(value, list):
        raise ValueError(f"{name} must be an array.")
    return value


def _notes(review, key):
    return tuple(_text(item, key) for item in _list(review.get(key, []), key))


def _assumptions(review):
    assumptions = []
    for entry in _list(review.get("assumptions", []), "assumptions"):
        entry = _object(entry, "assumption", ("statement", "required_for_rating"))
        assumptions.append(Assumption(_text(entry.get("statement"), "assumption statement"),
                                      entry.get("required_for_rating", True)))
    return tuple(assumptions)


def _reviewed_factor(review, field, required_kinds, reviewer):
    entry = review.get(field)
    if entry is None:
        return None, (), tuple(f"{field} requires evidence of {kind.replace('_', ' ')}."
                               for kind in required_kinds)
    entry = _object(entry, field, ("rating", "justification", "evidence"))
    provided_kinds, sources = set(), []
    for observation in _list(entry.get("evidence", []), f"{field} evidence"):
        observation = _object(observation, "factor evidence", ("kind", "source", "observation"))
        kind = _text(observation.get("kind"), "evidence kind")
        if kind not in {"threat_context", "access_and_protections", "impact_context", "effective_permissions"}:
            raise ValueError(f"Unknown evidence kind: {kind}.")
        source = _text(observation.get("source"), "evidence source")
        fact = _text(observation.get("observation"), "evidence observation")
        provided_kinds.add(kind)
        sources.append(Evidence(f"Analyst review ({reviewer}) / {kind} / {source}", fact))

    gaps = [f"{field} requires evidence of {kind.replace('_', ' ')}."
            for kind in required_kinds if kind not in provided_kinds]
    label, justification = entry.get("rating"), entry.get("justification")
    rating = Rating(label) if label is not None else None
    if rating is None or justification is None or (isinstance(justification, str) and not justification.strip()):
        gaps.append(f"{field} requires a rating and a nonblank justification.")
        return None, tuple(sources), tuple(gaps)
    justification = _text(justification, f"{field} justification")
    return (None if gaps else JustifiedRating(rating, justification)), tuple(sources), tuple(gaps)


def _default_scenario(control, profile, reason, review):
    threat_type = ThreatType(profile.threat_type)
    threat_source, threat_event, consequence = (
        profile.threat_source, profile.threat_scenario, profile.potential_consequences,
    )
    if control == "2.10":
        threat_source = "An actor who could obtain the IAM user's console password"
        threat_event = "Unauthorized console sign-in using the IAM user's password"
    if review.get("scenario") is not None:
        scenario = _object(review["scenario"], "scenario",
                           ("threat_type", "threat_source", "threat_event", "potential_consequences"))
        selected_type = ThreatType(scenario.get("threat_type", threat_type))
        if selected_type is not threat_type and not {"threat_source", "threat_event", "potential_consequences"} <= scenario.keys():
            raise ValueError("Changing the threat type requires the source, event and potential consequences.")
        threat_type = selected_type
        threat_source = _text(scenario.get("threat_source", threat_source), "threat source")
        threat_event = _text(scenario.get("threat_event", threat_event), "threat event")
        consequence = _text(scenario.get("potential_consequences", consequence), "potential consequences")
    return ThreatScenario(threat_type, threat_source, threat_event, reason, consequence,
                          _notes(review, "existing_protections"))


def assess_failed_control(control, reason, evidence, *, review=None, historical=False):
    """Assess a CIS failure. The caller preserves its original compliance status."""
    profile = REGISTRY[control]
    review_supplied = review is not None
    review = {} if review is None else _object(review, "analyst review", (
        "reviewer", "scenario", "event_likelihood", "adverse_impact_likelihood",
        "impact_magnitude", "assumptions", "evidence_gaps", "limitations", "existing_protections",
    ))
    reviewer = _text(review.get("reviewer"), "reviewer") if review_supplied else None
    scenario = _default_scenario(control, profile, reason, review)
    source = "Historical CIS scan" if historical else "CIS scan AWS evidence"
    observations = [Evidence(source, reason)] if evidence else []
    limitations = list(_notes(review, "limitations"))
    assumptions = list(_assumptions(review))
    gaps = list(_notes(review, "evidence_gaps"))
    if not evidence:
        gaps.append("The failure has no supporting scanner evidence.")

    if control == "2.10":
        limitations.append(_MFA_LIMITATION)
        assumptions.append(_MFA_ASSUMPTION)
        device_count = evidence.get("mfa_device_count")
        if evidence.get("console_password_enabled") is True and type(device_count) is int and device_count == 0:
            observations.append(Evidence(source, "Console password is enabled and zero MFA devices were recorded."))
        else:
            gaps.append("The finding lacks confirmed console password and MFA device evidence.")
        inventory = evidence.get("permissions_inventory")
        if inventory:
            observations.append(Evidence(source, "The scan recorded partial IAM policy and group inventory."))
    if historical:
        limitations.append("The evidence is from a saved historical scan. Its findings do not establish current AWS state.")

    ratings = {}
    for field, kinds in _FACTOR_EVIDENCE.items():
        if control == "2.10" and field == "impact_magnitude":
            kinds += ("effective_permissions",)
        ratings[field], reviewed_evidence, missing = _reviewed_factor(review, field, kinds, reviewer)
        observations.extend(reviewed_evidence)
        gaps.extend(missing)

    assessment = assess(AssessmentInput(
        scenario=scenario, **ratings, observed_evidence=tuple(observations),
        assumptions=tuple(assumptions), evidence_gaps=tuple(gaps), limitations=tuple(limitations),
    )).to_dict()
    assessment["criteria"] = {
        "event_likelihood": profile.initiation_criteria,
        "adverse_impact_likelihood": profile.adverse_impact_criteria,
        "impact_magnitude": profile.impact_criteria,
    }
    if review_supplied:
        assessment["analyst_review"] = deepcopy(review)
    return assessment
