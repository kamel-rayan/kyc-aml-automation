"""
Tests for the analyst decision log (analyst_review.py + DatabaseHandler).

An analyst's decision on an escalated case must be: recorded with who, what
and why; flagged when it overrides the system; part of the hash-chained audit
trail; impossible to edit; and correctable only by a linked amendment.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

import config
from analyst_review import DecisionError, detect_overrides, record_decision
from compliance_report_generator import build_report, generate_report
from main import process_document

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "sample_kyc_documents"
REASON = "Checked passport and listing; documented in case notes"


@pytest.fixture()
def blocked_case(db):
    """Doc 02: sanctions MATCH -> system BLOCK, escalated P1."""
    return process_document(DOCS / "02_flagged_sanctions_match.pdf", db)["case_id"]


@pytest.fixture()
def referred_case(db):
    """Doc 03: PEP + MSB -> High risk, system REFER, escalated P2."""
    return process_document(DOCS / "03_high_risk_pep_msb.pdf", db)["case_id"]


def _actions(db, case_id):
    return [e["action"] for e in db.get_audit_trail(case_id)]


# --------------------------------------------------------------------------- #
# Recording and override detection
# --------------------------------------------------------------------------- #
def test_decision_on_non_escalated_case_is_rejected(db):
    case_id = process_document(DOCS / "01_clean_customer.pdf", db)["case_id"]
    with pytest.raises(DecisionError) as e:
        record_decision(db, case_id, "A102", "APPROVE", REASON)
    assert e.value.code == "NOT_ESCALATED" and e.value.status == 409
    assert db.get_analyst_decisions(case_id) == []


def test_unknown_case(db):
    with pytest.raises(DecisionError) as e:
        record_decision(db, "KYC-NOPE", "A102", "APPROVE", REASON)
    assert e.value.code == "CASE_NOT_FOUND" and e.value.status == 404


def test_approving_a_blocked_case_is_an_audited_override(db, blocked_case):
    d = record_decision(db, blocked_case, "A102", "approve", REASON)
    assert d["decision"] == "APPROVE" and d["is_final"]
    assert d["system_decision"] == "BLOCK" and d["system_risk_level"] == "High"
    assert d["is_override"] and d["overrides"][0]["type"] == "DECISION"

    trail = db.get_audit_trail(blocked_case)
    entry = trail[-1]
    assert entry["action"] == "ANALYST_DECISION" and entry["actor"] == "analyst:A102"
    assert entry["details"]["reason"] == REASON and entry["details"]["is_override"] is True
    assert entry["entry_hash"] == d["audit_entry_hash"]
    assert db.verify_audit_chain()["valid"]

    review = db.latest_review(blocked_case)
    assert review["status"] == "DECIDED" and review["assigned_to"] == "A102"
    assert blocked_case not in {r["case_id"] for r in db.open_reviews()}


def test_reject_on_blocked_case_is_not_an_override(db, blocked_case):
    d = record_decision(db, blocked_case, "A102", "REJECT", REASON)
    assert not d["is_override"] and d["overrides"] == []


def test_risk_downgrade_is_an_override(db, referred_case):
    d = record_decision(db, referred_case, "A102", "APPROVE", REASON, final_risk_level="medium")
    assert d["system_decision"] == "REFER"          # system asked a human: approving isn't an override
    assert d["final_risk_level"] == "Medium"
    assert [o["type"] for o in d["overrides"]] == ["RISK_DOWNGRADE"]


def test_detect_overrides_matrix():
    assert detect_overrides("APPROVE", "BLOCK", "High", "High")[0]["type"] == "DECISION"
    assert detect_overrides("REJECT", "AUTO_APPROVE", "Low", "Low")[0]["type"] == "DECISION"
    assert detect_overrides("REJECT", "REFER", "High", "High") == []
    assert detect_overrides("APPROVE", "REFER", "Medium", "High")[0]["type"] == "RISK_UPGRADE"
    assert detect_overrides("REQUEST_INFO", "BLOCK", "High", None) == []


@pytest.mark.parametrize("kwargs,code", [
    ({"analyst_id": "", "decision": "APPROVE", "reason": REASON}, "MISSING_ANALYST_ID"),
    ({"analyst_id": "A1", "decision": "MAYBE", "reason": REASON}, "BAD_DECISION"),
    ({"analyst_id": "A1", "decision": "APPROVE", "reason": "   "}, "REASON_REQUIRED"),
    ({"analyst_id": "A1", "decision": "APPROVE", "reason": "ok"}, "REASON_REQUIRED"),
    ({"analyst_id": "A1", "decision": "APPROVE", "reason": REASON, "final_risk_level": "Extreme"},
     "BAD_RISK_LEVEL"),
])
def test_input_validation(db, blocked_case, kwargs, code):
    with pytest.raises(DecisionError) as e:
        record_decision(db, blocked_case, **kwargs)
    assert e.value.code == code and e.value.status == 400
    assert db.get_analyst_decisions(blocked_case) == []


# --------------------------------------------------------------------------- #
# One final decision; corrections are linked amendments
# --------------------------------------------------------------------------- #
def test_second_final_decision_is_rejected(db, blocked_case):
    record_decision(db, blocked_case, "A102", "REJECT", REASON)
    with pytest.raises(DecisionError) as e:
        record_decision(db, blocked_case, "A205", "APPROVE", REASON)
    assert e.value.code == "ALREADY_DECIDED" and e.value.status == 409
    assert len(db.get_analyst_decisions(blocked_case)) == 1


def test_amendment_is_a_new_linked_event(db, blocked_case):
    first = record_decision(db, blocked_case, "A102", "APPROVE", REASON)
    amended = record_decision(db, blocked_case, "MLRO-01", "REJECT",
                              "MLRO reversed: listing photo matches", amends_decision_id=first["decision_id"])
    assert amended["amends_decision_id"] == first["decision_id"] and not amended["is_override"]

    decisions = db.get_analyst_decisions(blocked_case)
    assert [d["decision"] for d in decisions] == ["APPROVE", "REJECT"]   # original kept
    entry = db.get_audit_trail(blocked_case)[-1]
    assert entry["action"] == "ANALYST_DECISION_AMENDED"
    assert entry["details"]["amends_entry_hash"] == first["audit_entry_hash"]
    assert db.verify_audit_chain()["valid"]


def test_amendment_must_point_at_latest_decision(db, blocked_case):
    first = record_decision(db, blocked_case, "A102", "APPROVE", REASON)
    record_decision(db, blocked_case, "A102", "REJECT", REASON, amends_decision_id=first["decision_id"])
    with pytest.raises(DecisionError) as e:   # stale id
        record_decision(db, blocked_case, "A102", "APPROVE", REASON, amends_decision_id=first["decision_id"])
    assert e.value.code == "BAD_AMENDMENT"


def test_interim_decisions_keep_review_open(db, blocked_case, referred_case):
    record_decision(db, referred_case, "A102", "REQUEST_INFO", "Need proof of source of funds")
    assert db.latest_review(referred_case)["status"] == "OPEN"
    record_decision(db, referred_case, "A102", "ESCALATE_TO_MLRO", "PEP relative: MLRO sign-off needed")
    review = db.latest_review(referred_case)
    assert review["status"] == "OPEN" and review["priority"] == "P1"
    record_decision(db, referred_case, "MLRO-01", "APPROVE", "EDD complete, senior approval on file")
    assert db.latest_review(referred_case)["status"] == "DECIDED"
    assert _actions(db, referred_case).count("ANALYST_DECISION") == 3


# --------------------------------------------------------------------------- #
# Tamper resistance
# --------------------------------------------------------------------------- #
def test_analyst_decisions_are_append_only(db, blocked_case):
    record_decision(db, blocked_case, "A102", "APPROVE", REASON)
    with sqlite3.connect(db.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE analyst_decisions SET decision='REJECT'")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM analyst_decisions")


def test_editing_a_decision_in_the_audit_log_breaks_the_chain(db, blocked_case):
    d = record_decision(db, blocked_case, "A102", "APPROVE", REASON)
    with sqlite3.connect(db.db_path) as conn:
        conn.execute("DROP TRIGGER audit_log_no_update")
        conn.execute("UPDATE audit_log SET actor='analyst:SOMEONE_ELSE' WHERE entry_hash=?",
                     (d["audit_entry_hash"],))
    assert not db.verify_audit_chain()["valid"]


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #
def test_report_shows_analyst_review(db, blocked_case):
    before = build_report(db.get_case_bundle(blocked_case))["analyst_review"]
    assert before["escalated"] and before["final_decision"] is None and before["priority"] == "P1"

    record_decision(db, blocked_case, "A102", "APPROVE", REASON)
    rep = generate_report(db.get_case_bundle(blocked_case), audit_chain=db.verify_audit_chain())
    db.save_report(blocked_case, rep["json_path"], rep["pdf_path"], rep["report_sha256"], regenerated=True)
    review = rep["report"]["analyst_review"]
    assert review["final_decision"]["decision"] == "APPROVE" and review["final_decision"]["is_override"]
    assert rep["report"]["decision"]["code"] == "BLOCK"   # the system's own call is kept as it was
    pdf = config.BASE_DIR / rep["pdf_path"] if not Path(rep["pdf_path"]).is_absolute() else Path(rep["pdf_path"])
    assert pdf.read_bytes()[:4] == b"%PDF"
    assert db.get_case_bundle(blocked_case)["case"]["status"] == "COMPLETED"
    assert _actions(db, blocked_case)[-1] == "REPORT_REGENERATED"


def test_report_for_non_escalated_case(db):
    case_id = process_document(DOCS / "01_clean_customer.pdf", db)["case_id"]
    review = build_report(db.get_case_bundle(case_id))["analyst_review"]
    assert review == {"escalated": False, "review_id": None, "priority": None, "review_status": None,
                      "final_decision": None, "decisions": []}


# --------------------------------------------------------------------------- #
# REST API
# --------------------------------------------------------------------------- #
@pytest.fixture()
def client():
    pytest.importorskip("flask")
    import api_server
    api_server.app.config["TESTING"] = True
    return api_server.app.test_client()


def test_api_decision_flow(client):
    import api_server
    case_id = process_document(DOCS / "02_flagged_sanctions_match.pdf", api_server.db)["case_id"]
    body = {"case_id": case_id, "analyst_id": "A102", "decision": "APPROVE", "reason": REASON}

    r = client.post("/api/v1/decision", json={**body, "reason": ""})
    assert r.status_code == 400 and r.json["error"]["code"] == "REASON_REQUIRED"

    r = client.post("/api/v1/decision", json=body)
    assert r.status_code == 200, r.json
    assert r.json["is_override"] and r.json["audit_action"] == "ANALYST_DECISION"
    first_id = r.json["decision_id"]

    r = client.post("/api/v1/decision", json=body)
    assert r.status_code == 409 and r.json["error"]["code"] == "ALREADY_DECIDED"

    r = client.post("/api/v1/decision", json={**body, "decision": "REJECT", "amends_decision_id": first_id})
    assert r.status_code == 200 and r.json["audit_action"] == "ANALYST_DECISION_AMENDED"

    decisions = client.get(f"/api/v1/cases/{case_id}/decisions").json
    assert [d["decision"] for d in decisions] == ["APPROVE", "REJECT"]
    assert client.get(f"/api/v1/cases/{case_id}").json["analyst_decisions"][-1]["decision"] == "REJECT"
    assert client.get("/api/v1/audit/verify").json["valid"]

    report = json.loads((config.REPORTS_DIR / f"{case_id}.json").read_text())
    assert report["analyst_review"]["final_decision"]["decision"] == "REJECT"


def test_api_decision_errors(client):
    r = client.post("/api/v1/decision", json={"case_id": "KYC-NOPE", "analyst_id": "A1",
                                              "decision": "APPROVE", "reason": REASON})
    assert r.status_code == 404 and r.json["error"]["code"] == "CASE_NOT_FOUND"
    import api_server
    clean = process_document(DOCS / "01_clean_customer.pdf", api_server.db)["case_id"]
    r = client.post("/api/v1/decision", json={"case_id": clean, "analyst_id": "A1",
                                              "decision": "APPROVE", "reason": REASON})
    assert r.status_code == 409 and r.json["error"]["code"] == "NOT_ESCALATED"
    assert client.get("/api/v1/cases/KYC-NOPE/decisions").status_code == 404
