package suspense.gate_test

import rego.v1

import data.suspense

import data.suspense.fixture

error_rules(r) := {f.rule | some f in r.findings; f.severity == "error"}

card(r, item) := c if {
	some c in r.cards
	c.item == item
}

# --- the control: the day's accounting is believed --------------------------------

test_control_gate_passes_and_renders_consistent if {
	r := suspense.gate with input as fixture.control_input
	r.valid == true
	count(r.findings) == 0
	r.verdict == "consistent"
}

test_control_renders_one_card_per_board_number if {
	r := suspense.gate with input as fixture.control_input
	count(r.cards) == 5
	r.cards[0].area == "board"
}

test_control_card_verdicts_are_all_consistent if {
	r := suspense.gate with input as fixture.control_input
	count([c | some c in r.cards; c.verdict == "consistent"]) == 5
}

test_control_card_details if {
	r := suspense.gate with input as fixture.control_input
	card(r, "rows in").detail == "closing says 12 rows received; the four outcomes account for 12 (closing.yaml)"
	card(r, "suspended").detail == "closing says 3 suspended; the export carries 3 envelopes (closing.yaml, export.yaml)"
	card(r, "quarantined").detail == "closing says 1 quarantined; the export carries 1 in quarantine (closing.yaml, export.yaml)"
	card(r, "expired").detail == "closing says 1 past their watermark, parked with reason codes (closing.yaml)"
}

# --- the closing record at the gate ------------------------------------------------

test_closing_missing if {
	r := suspense.gate with input as {"export": fixture.export, "ledger": fixture.ledger, "today": fixture.today}
	not r.valid
	error_rules(r)["closing/missing"]
	r.verdict == "unreadable"
}

test_closing_version_required if {
	c := fixture.with_field(fixture.closing, {"version": null})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["closing/version-required"]
	r.verdict == "unreadable"
}

test_closing_dataset_required if {
	c := fixture.with_field(fixture.closing, {"dataset": ""})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["closing/dataset-required"]
}

test_closing_date_invalid if {
	c := fixture.with_field(fixture.closing, {"date": "October 20"})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["closing/date-invalid"]
}

test_closing_owner_required if {
	c := fixture.with_field(fixture.closing, {"owner": ""})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["closing/owner-required"]
}

# --- the board's own numbers --------------------------------------------------------

test_counts_must_be_object if {
	c := fixture.with_field(fixture.closing, {"counts": [12, 7, 3, 1, 1]})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["closing/counts-must-be-object"]

	# a board the gate cannot read renders no cards
	count(r.cards) == 0
	r.verdict == "unreadable"
}

test_counts_required_per_number if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": null})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["counts/rows-in-required"]
}

test_counts_must_be_whole_numbers if {
	c := fixture.with_counts(fixture.closing, {"matched": 7.5})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["counts/matched-required"]
}

# --- the resolution ledger at the gate ----------------------------------------------

test_ledger_missing if {
	r := suspense.gate with input as {"export": fixture.export, "closing": fixture.closing, "today": fixture.today}
	not r.valid
	error_rules(r)["ledger/missing"]
	r.verdict == "unreadable"
}

test_ledger_version_required if {
	l := fixture.with_field(fixture.ledger, {"version": "one"})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["ledger/version-required"]
}

test_ledger_dataset_required if {
	l := fixture.with_field(fixture.ledger, {"dataset": null})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["ledger/dataset-required"]
}

test_ledger_entries_must_be_array if {
	l := fixture.with_field(fixture.ledger, {"entries": {}})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["ledger/entries-must-be-array"]
}

test_ledger_row_must_be_object if {
	l := fixture.with_field(fixture.ledger, {"entries": array.concat(fixture.ledger.entries, ["res-0003"])})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["ledger/row-must-be-object"]
}

test_ledger_restatements_must_be_array if {
	l := fixture.with_field(fixture.ledger, {"restatements": null})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["ledger/restatements-must-be-array"]
}

test_entry_name_required if {
	l := fixture.with_entry_field(fixture.ledger, "res-0002", {"entry": ""})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["entry/entry-required"]
}

test_entry_row_required if {
	l := fixture.with_entry_field(fixture.ledger, "res-0002", {"row": null})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["entry/row-required"]
}

test_entry_resolved_on_invalid if {
	l := fixture.with_entry_field(fixture.ledger, "res-0002", {"resolvedOn": "2026-10-32"})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["entry/resolved-on-invalid"]
}

test_entry_duplicate if {
	l := fixture.with_field(fixture.ledger, {"entries": array.concat(fixture.ledger.entries, [fixture.ledger.entries[0]])})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["entry/entry-duplicate"]
}

test_restatement_restated_on_invalid if {
	l := fixture.with_restatement_field(fixture.ledger, "rest-0001", {"restatedOn": ""})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["restatement/restated-on-invalid"]
}

# --- the joins: the documents must speak for the same day and dataset ---------------

test_closing_dataset_mismatch if {
	c := fixture.with_field(fixture.closing, {"dataset": "billing.invoices"})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["gate/dataset-mismatch"]
	r.verdict == "drifts"
}

test_closing_date_mismatch if {
	c := fixture.with_field(fixture.closing, {"date": "2026-10-19"})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["gate/date-mismatch"]
	r.verdict == "drifts"
}

test_ledger_dataset_mismatch if {
	l := fixture.with_field(fixture.ledger, {"dataset": "billing.invoices"})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["gate/ledger-dataset-mismatch"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

# --- the drifts, named ---------------------------------------------------------------

# (1) The identity breach, unaccounted: the issue's named broken
# variant. Rows disappeared between states — an incident, not a
# Tuesday.
test_identity_breach_unaccounted if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": 13})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["gate/identity-breach"]
	r.verdict == "drifts"
}

test_identity_breach_unaccounted_bites_exactly_once if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": 13})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	count(r.findings) == 1
}

test_identity_breach_unaccounted_names_the_gap if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": 13})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	some f in r.findings
	f.rule == "gate/identity-breach"
	contains(f.message, "unaccounted")
	contains(f.message, "1 row")
}

test_identity_breach_unaccounted_colors_the_whole_board if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": 13})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	count(r.cards) == 5
	count([x | some x in r.cards; x.verdict == "drifts"]) == 5
}

# (1, the other side) The identity breach, accounted twice: a row is
# in exactly one state at a time.
test_identity_breach_accounted_twice if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": 11})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["gate/identity-breach"]
	some f in r.findings
	f.rule == "gate/identity-breach"
	contains(f.message, "accounted twice")
	r.verdict == "drifts"
}

# (2) The suspended mismatch, with the identity still closed: the
# issue's named broken variant. A row that never appears in the
# identity is exactly what quietly rots.
test_suspended_mismatch if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": 13, "suspended": 4})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["gate/suspended-mismatch"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

test_suspended_mismatch_card_renders_drifts if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": 13, "suspended": 4})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	card(r, "suspended").verdict == "drifts"
	card(r, "rows in").verdict == "consistent"
}

# (3) The quarantined mismatch, the same join for the bad-data exit.
test_quarantined_mismatch if {
	c := fixture.with_counts(fixture.closing, {"rowsIn": 13, "quarantined": 2})
	r := suspense.gate with input as fixture.gate_input(fixture.export, c, fixture.ledger)
	not r.valid
	error_rules(r)["gate/quarantined-mismatch"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

# (4) The unscoped restatement: the issue's named broken variant. A
# blanket rerun behind which nobody can state what changed.
test_restatement_unscoped if {
	l := fixture.with_restatement_field(fixture.ledger, "rest-0001", {"entries": []})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["gate/restatement-unscoped"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

test_restatement_unscoped_finding_names_the_restatement if {
	l := fixture.with_restatement_field(fixture.ledger, "rest-0001", {"entries": []})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	some f in r.findings
	f.rule == "gate/restatement-unscoped"
	contains(f.message, "rest-0001")
}

# (5) The unknown entry: scope computed from recorded entries, never
# asserted by the restatement.
test_restatement_entry_unknown if {
	l := fixture.with_restatement_field(fixture.ledger, "rest-0001", {"entries": ["res-0009"]})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["gate/restatement-entry-unknown"]
	some f in r.findings
	f.rule == "gate/restatement-entry-unknown"
	contains(f.message, "res-0009")
	r.verdict == "drifts"
}

# (6) The entry that enabled nothing: the issue's named broken
# variant. An entry that cannot scope anything is a currency nobody
# can spend.
test_entry_scope_required if {
	l := fixture.with_entry_field(fixture.ledger, "res-0002", {"scope": null})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["gate/entry-scope-required"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

test_entry_scope_required_finding_names_the_entry if {
	l := fixture.with_entry_field(fixture.ledger, "res-0002", {"scope": null})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	some f in r.findings
	f.rule == "gate/entry-scope-required"
	contains(f.message, "res-0002")
}

test_entry_scope_must_be_complete if {
	l := fixture.with_entry_field(fixture.ledger, "res-0002", {"scope": {"keys": ["turbine-0122"], "window": "2026-10-14"}})
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	not r.valid
	error_rules(r)["gate/entry-scope-required"]
}

# An uncited ledger entry is availability, not drift: the ledger
# keeps every recorded resolution whether a restatement spent it or
# not — res-0002 sits uncited in the control and never bites, and
# dropping it changes nothing at the gate.
test_uncited_entry_is_not_a_finding if {
	l := fixture.without_entry(fixture.ledger, "res-0002")
	r := suspense.gate with input as fixture.gate_input(fixture.export, fixture.closing, l)
	r.valid == true
	count(r.findings) == 0
	r.verdict == "consistent"
}

# --- the gate re-reports the export's own findings -----------------------------------

test_gate_fails_on_an_export_past_its_watermark if {
	e := fixture.with_suspense_field(fixture.export, "scada-log-2201", {"firstSeen": "2026-09-15"})
	r := suspense.gate with input as fixture.gate_input(e, fixture.closing, fixture.ledger)
	not r.valid
	error_rules(r)["ttl/expired-still-suspended"]
	r.verdict == "unreadable"
}

test_gate_fails_on_an_export_it_cannot_read_at_all if {
	r := suspense.gate with input as {
		"export": "not an object",
		"closing": fixture.closing,
		"ledger": fixture.ledger,
		"today": fixture.today,
	}
	not r.valid
	error_rules(r)["export/missing"]
	r.verdict == "unreadable"
}
