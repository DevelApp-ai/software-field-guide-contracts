package suspense.audit_test

import rego.v1

import data.suspense

import data.suspense.fixture

error_rules(r) := {f.rule | some f in r.findings; f.severity == "error"}

card(r, item) := c if {
	some c in r.cards
	c.item == item
}

# --- the control: one audit, the whole answer -----------------------------------

test_control_audit_is_consistent if {
	r := suspense.audit with input as fixture.control_input
	r.valid == true
	count(r.findings) == 0
	r.verdict == "consistent"
}

test_control_audit_shape if {
	r := suspense.audit with input as fixture.control_input
	object.keys(r) == {"valid", "findings", "cards", "verdict"}
	count(r.cards) == 5
}

test_control_audit_cards_carry_the_board if {
	r := suspense.audit with input as fixture.control_input
	card(r, "rows in").area == "board"
	card(r, "rows in").verdict == "consistent"
	card(r, "expired").verdict == "consistent"
}

# --- the composed union: shared conditions report once ---------------------------

# The export's own findings are sets in both analyzers, so an export
# stamped wrong is reported by the audit exactly once — the union
# deduplicates, not double-counts.
test_audit_reports_an_unversioned_export_once if {
	e := fixture.with_field(fixture.export, {"version": null})
	r := suspense.audit with input as fixture.gate_input(e, fixture.closing, fixture.ledger)
	count([f | some f in r.findings; f.rule == "export/version-required"]) == 1
	r.verdict == "unreadable"
}

test_audit_reports_a_missing_export_once if {
	r := suspense.audit with input as {
		"closing": fixture.closing,
		"ledger": fixture.ledger,
		"today": fixture.today,
	}
	count([f | some f in r.findings; f.rule == "export/missing"]) == 1
	r.verdict == "unreadable"
}

test_audit_reports_a_missing_closing_record_once if {
	r := suspense.audit with input as object.remove(fixture.control_input, {"closing"})
	count([f | some f in r.findings; f.rule == "closing/missing"]) == 1
	r.verdict == "unreadable"
}

test_audit_reports_a_row_past_its_watermark_once if {
	e := fixture.with_suspense_field(fixture.export, "scada-log-2201", {"firstSeen": "2026-09-15"})
	r := suspense.audit with input as fixture.gate_input(e, fixture.closing, fixture.ledger)
	count([f | some f in r.findings; f.rule == "ttl/expired-still-suspended"]) == 1
	r.verdict == "unreadable"
}

# --- the drifts reach the composed verdict -----------------------------------------

test_audit_drifts_when_the_identity_does_not_close if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": 13})
	r := suspense.audit with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	count(r.findings) == 1
	error_rules(r)["gate/identity-breach"]
	r.verdict == "drifts"
}

test_audit_drifts_on_a_suspended_mismatch if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": 13, "suspended": 4})
	r := suspense.audit with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	count(r.findings) == 1
	error_rules(r)["gate/suspended-mismatch"]
	r.verdict == "drifts"
}

test_audit_drifts_on_an_unscoped_restatement if {
	l := fixture.with_restatement_field(fixture.ledger, "rest-0001", {"entries": []})
	r := suspense.audit with input as fixture.gate_input(fixture.export, fixture.closing, l)
	count(r.findings) == 1
	error_rules(r)["gate/restatement-unscoped"]
	r.verdict == "drifts"
}

test_audit_drifts_on_the_wrong_ledger_dataset if {
	l := fixture.with_field(fixture.ledger, {"dataset": "billing.invoices"})
	r := suspense.audit with input as fixture.gate_input(fixture.export, fixture.closing, l)
	count(r.findings) == 1
	error_rules(r)["gate/ledger-dataset-mismatch"]
	r.verdict == "drifts"
}

# --- the ladder reaches the audit verdict honestly ----------------------------------

test_audit_verdict_is_unreadable_when_the_clock_is_not_a_date if {
	r := suspense.audit with input as object.union(object.remove(fixture.control_input, {"today"}), {"today": "not a date"})
	not r.valid
	r.verdict == "unreadable"
}

# A board the audit cannot read renders no cards: malformed counts
# are findings, not cards.
test_audit_renders_no_cards_when_the_board_is_unreadable if {
	c := fixture.with_field(fixture.closing, {"counts": null})
	r := suspense.audit with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	count(r.cards) == 0
	r.verdict == "unreadable"
}
