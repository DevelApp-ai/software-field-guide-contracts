package trunk.audit_test

import rego.v1

import data.trunk

import data.trunk.fixture

error_rules(r) := {f.rule | some f in r.findings; f.severity == "error"}

card(r, item) := c if {
	some c in r.cards
	c.item == item
}

# --- the control: one audit, the whole answer -----------------------------------

test_control_audit_is_consistent if {
	r := trunk.audit with input as fixture.control_input
	r.valid == true
	count(r.findings) == 0
	r.verdict == "consistent"
}

test_control_audit_shape if {
	r := trunk.audit with input as fixture.control_input
	object.keys(r) == {"valid", "findings", "cards", "verdict"}
	count(r.cards) == 5
}

test_control_audit_cards_carry_the_branches if {
	r := trunk.audit with input as fixture.control_input
	card(r, "main").area == "branch"
	card(r, "main").verdict == "consistent"
	card(r, "release/2026.10").verdict == "consistent"
}

# --- the composed union: shared conditions report once ---------------------------

# The inventory's own findings are sets in both analyzers, so an
# inventory stamped wrong is reported by the audit exactly once —
# the union deduplicates, not double-counts.
test_audit_reports_an_unversioned_inventory_once if {
	e := fixture.with_field(fixture.inventory, {"version": null})
	r := trunk.audit with input as fixture.gate_input(e, fixture.policy)
	count([f | some f in r.findings; f.rule == "inventory/version-required"]) == 1
	r.verdict == "unreadable"
}

test_audit_reports_a_missing_inventory_once if {
	r := trunk.audit with input as {
		"policy": fixture.policy,
		"today": fixture.today,
	}
	count([f | some f in r.findings; f.rule == "inventory/missing"]) == 1
	r.verdict == "unreadable"
}

test_audit_reports_a_missing_policy_once if {
	r := trunk.audit with input as object.remove(fixture.control_input, {"policy"})
	count([f | some f in r.findings; f.rule == "policy/missing"]) == 1
	r.verdict == "unreadable"
}

test_audit_reports_an_unprotected_trunk_once if {
	e := fixture.with_branch_field(fixture.inventory, "main", {"protected": false})
	r := trunk.audit with input as fixture.gate_input(e, fixture.policy)
	count([f | some f in r.findings; f.rule == "trunk/protected-required"]) == 1
	r.verdict == "unreadable"
}

# --- the drifts reach the composed verdict -----------------------------------------

test_audit_drifts_on_an_unearned_release_branch if {
	p := fixture.without_matrix_row(fixture.policy, "release/2026.11")
	r := trunk.audit with input as fixture.gate_input(fixture.inventory, p)
	count(r.findings) == 1
	error_rules(r)["gate/release-unearned"]
	r.verdict == "drifts"
}

test_audit_drifts_on_an_aging_review_branch if {
	e := fixture.with_branch_field(fixture.inventory, "feature/invoice-attachments", {"createdOn": "2026-10-01"})
	r := trunk.audit with input as fixture.gate_input(e, fixture.policy)
	count(r.findings) == 1
	error_rules(r)["gate/review-branch-aging"]
	r.verdict == "drifts"
}

test_audit_drifts_on_a_direct_trunk_merge if {
	e := fixture.add_merge(fixture.inventory, {
		"merge": "m-0355",
		"into": "main",
		"from": "hotfix/webhook-timeout",
		"mergedOn": "2026-10-20",
		"via": "direct",
	})
	r := trunk.audit with input as fixture.gate_input(e, fixture.policy)
	count(r.findings) == 1
	error_rules(r)["gate/trunk-merge-direct"]
	r.verdict == "drifts"
}

test_audit_drifts_on_the_wrong_repository if {
	p := fixture.with_field(fixture.policy, {"repository": "storefront/legacy"})
	r := trunk.audit with input as fixture.gate_input(fixture.inventory, p)
	count(r.findings) == 1
	error_rules(r)["gate/repository-mismatch"]
	r.verdict == "drifts"
}

# --- the ladder reaches the audit verdict honestly ----------------------------------

test_audit_verdict_is_unreadable_when_the_clock_is_not_a_date if {
	r := trunk.audit with input as object.union(object.remove(fixture.control_input, {"today"}), {"today": "not a date"})
	not r.valid
	r.verdict == "unreadable"
}

# A topology the audit cannot read renders no cards: malformed
# branches are findings, not cards.
test_audit_renders_no_cards_when_the_inventory_is_unreadable if {
	e := fixture.with_field(fixture.inventory, {"branches": null})
	r := trunk.audit with input as fixture.gate_input(e, fixture.policy)
	count(r.cards) == 0
	r.verdict == "unreadable"
}
