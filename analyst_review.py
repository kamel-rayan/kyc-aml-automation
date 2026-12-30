"""
analyst_review.py — Stage 6: the analyst's decision on an escalated case.

Cases the pipeline can't settle on its own go to the review queue
(`ESCALATED_FOR_REVIEW`). This module records what the human analyst decided,
why, and whether that decision overrides the system, as an event in the
same hash-chained audit trail as every automated step.

Decisions
---------
APPROVE           final  - onboard the customer
REJECT            final  - decline the customer
REQUEST_INFO      interim - ask the customer for more documents; review stays open
ESCALATE_TO_MLRO  interim - hand to the MLRO; review stays open at priority P1

Rules
-----
* Only escalated cases can be decided (a straight-through case has no review).
* A reason is always required.
* An override is detected and recorded, never silently accepted:
  - APPROVE when the system said BLOCK (sanctions match)
  - REJECT when the system would have approved
  - a final risk level different from the system's (upgrade or downgrade)
* One final decision per case. A later correction is a new AMENDMENT event
  that names the decision it corrects; the original is never edited.

    python analyst_review.py KYC-... --analyst A102 --decision APPROVE \\
        --reason "Name match cleared: passport DOB 1990 vs listed 1966"
"""

from __future__ import annotations

import config
from compliance_report_generator import decide
from database_handler import DatabaseHandler, DecisionConflictError

logger = config.get_logger("analyst_review")

FINAL_DECISIONS = {"APPROVE", "REJECT"}
INTERIM_DECISIONS = {"REQUEST_INFO", "ESCALATE_TO_MLRO"}
DECISIONS = FINAL_DECISIONS | INTERIM_DECISIONS
RISK_LEVELS = ("Low", "Medium", "High")
MIN_REASON_CHARS = 10
SYSTEM_APPROVES = {"AUTO_APPROVE", "APPROVE_CDD"}


class DecisionError(Exception):
    """Invalid analyst decision. `code` maps to the API error contract."""

    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def detect_overrides(decision: str, system_decision: str | None, system_risk_level: str | None,
                     final_risk_level: str | None) -> list[dict]:
    """List every way the analyst's call departs from the system's output."""
    overrides: list[dict] = []
    if decision == "APPROVE" and system_decision == "BLOCK":
        overrides.append({"type": "DECISION", "system": "BLOCK", "analyst": "APPROVE",
                          "detail": "Approved a case the system blocked (sanctions match)"})
    if decision == "REJECT" and system_decision in SYSTEM_APPROVES:
        overrides.append({"type": "DECISION", "system": system_decision, "analyst": "REJECT",
                          "detail": "Rejected a case the system would have approved"})
    if final_risk_level and system_risk_level and final_risk_level != system_risk_level:
        down = RISK_LEVELS.index(final_risk_level) < RISK_LEVELS.index(system_risk_level)
        overrides.append({"type": "RISK_DOWNGRADE" if down else "RISK_UPGRADE",
                          "system": system_risk_level, "analyst": final_risk_level,
                          "detail": f"Risk level changed from {system_risk_level} to {final_risk_level}"})
    return overrides


def record_decision(db: DatabaseHandler, case_id: str, analyst_id: str, decision: str, reason: str,
                    final_risk_level: str | None = None,
                    amends_decision_id: int | None = None) -> dict:
    """Validate and record one analyst decision. Returns the stored decision."""
    analyst_id = (analyst_id or "").strip()
    decision = (decision or "").strip().upper()
    reason = (reason or "").strip()
    if not analyst_id:
        raise DecisionError("MISSING_ANALYST_ID", "analyst_id is required")
    if len(analyst_id) > 100:
        raise DecisionError("BAD_ANALYST_ID", "analyst_id is too long (max 100)")
    if decision not in DECISIONS:
        raise DecisionError("BAD_DECISION", f"decision must be one of {sorted(DECISIONS)}")
    if len(reason) < MIN_REASON_CHARS:
        raise DecisionError("REASON_REQUIRED",
                            f"reason is required (at least {MIN_REASON_CHARS} characters)")
    if len(reason) > 2000:
        raise DecisionError("REASON_TOO_LONG", "reason is too long (max 2000 characters)")
    if final_risk_level is not None:
        final_risk_level = str(final_risk_level).strip().capitalize()
        if final_risk_level not in RISK_LEVELS:
            raise DecisionError("BAD_RISK_LEVEL", f"final_risk_level must be one of {list(RISK_LEVELS)}")
    if amends_decision_id is not None:
        try:
            amends_decision_id = int(amends_decision_id)
        except (TypeError, ValueError):
            raise DecisionError("BAD_AMENDMENT", "amends_decision_id must be an integer") from None

    try:
        bundle = db.get_case_bundle(case_id)
    except KeyError:
        raise DecisionError("CASE_NOT_FOUND", f"Unknown case_id {case_id}", 404) from None
    review = bundle.get("review")
    if review is None:
        raise DecisionError("NOT_ESCALATED",
                            "Case was not escalated for review, so there is no analyst decision to record",
                            409)

    system_decision = decide(bundle.get("screening"), bundle.get("risk"))
    system_risk_level = (bundle.get("risk") or {}).get("risk_level")
    final_risk_level = final_risk_level or system_risk_level
    overrides = detect_overrides(decision, system_decision, system_risk_level, final_risk_level)

    try:
        result = db.record_analyst_decision(
            case_id, review["id"], analyst_id, decision, decision in FINAL_DECISIONS, reason,
            system_decision, system_risk_level, final_risk_level, overrides, amends_decision_id)
    except DecisionConflictError as exc:
        raise DecisionError(exc.code, str(exc), 409) from None
    logger.info("Case %s: %s by %s%s", case_id, decision, analyst_id,
                " (OVERRIDE)" if overrides else "")
    return result


def final_decision(decisions: list[dict]) -> dict | None:
    """The decision currently in force: the latest one, if it is final."""
    if decisions and decisions[-1].get("is_final"):
        return decisions[-1]
    return None


if __name__ == "__main__":
    import argparse
    import json
    import sys

    from compliance_report_generator import generate_report

    p = argparse.ArgumentParser(description="Record an analyst decision on an escalated case")
    p.add_argument("case_id")
    p.add_argument("--analyst", required=True, help="analyst id")
    p.add_argument("--decision", required=True, choices=sorted(DECISIONS))
    p.add_argument("--reason", required=True)
    p.add_argument("--risk-level", choices=RISK_LEVELS, help="analyst's final risk level")
    p.add_argument("--amends", type=int, help="id of the decision this one corrects")
    a = p.parse_args()
    db = DatabaseHandler()
    try:
        res = record_decision(db, a.case_id, a.analyst, a.decision, a.reason, a.risk_level, a.amends)
    except DecisionError as exc:
        print(f"[{exc.code}] {exc.message}", file=sys.stderr)
        sys.exit(1)
    rep = generate_report(db.get_case_bundle(a.case_id), audit_chain=db.verify_audit_chain())
    db.save_report(a.case_id, rep["json_path"], rep["pdf_path"], rep["report_sha256"], regenerated=True)
    print(json.dumps({**res, "pdf_report": rep["pdf_path"]}, indent=2, ensure_ascii=False))
