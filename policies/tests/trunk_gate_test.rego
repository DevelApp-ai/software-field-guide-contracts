package trunk.gate_test

import rego.v1

import data.trunk

import data.trunk.fixture

error_rules(r) := {f.rule | some f in r.findings; f.severity == "error"}

card(r, item) := c if {
	some c in r.cards
	c.item == item
}

# --- the control: the repository's branches are believed ----------------------------

test_control_gate_passes_and_renders_consistent if {
	r := trunk.gate with input as fixture.control_input
	r.valid == true
	count(r.findings) == 0
	r.verdict == "consistent"
}

test_control_renders_one_card_per_branch if {
	r := trunk.gate with input as fixture.control_input
	count(r.cards) == 5
	r.cards[0].area == "branch"
}

test_control_card_verdicts_are_all_consistent if {
	r := trunk.gate with input as fixture.control_input
	count([c | some c in r.cards; c.verdict == "consistent"]) == 5
}

test_control_card_details if {
	r := trunk.gate with input as fixture.control_input
	card(r, "main").detail == "protected trunk, 2 merge(s) recorded, all by pull request (inventory.yaml)"
	card(r, "feature/checkout-refactor").detail == "review branch, 2 day(s) old inside the 14-day review window (inventory.yaml, policy.yaml)"
	card(r, "release/2026.11").detail == "release branch earned by a risk-matrix row, awaiting promotion (inventory.yaml, policy.yaml)"
	card(r, "release/2026.10").detail == "release branch, retired on 2026-10-05 (inventory.yaml, policy.yaml)"
}

# --- the trunk policy at the gate ---------------------------------------------------

test_policy_missing if {
	r := trunk.gate with input as {"inventory": fixture.inventory, "today": fixture.today}
	not r.valid
	error_rules(r)["policy/missing"]
	r.verdict == "unreadable"
}

test_policy_version_required if {
	p := fixture.with_field(fixture.policy, {"version": null})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["policy/version-required"]
	r.verdict == "unreadable"
}

test_policy_repository_required if {
	p := fixture.with_field(fixture.policy, {"repository": ""})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["policy/repository-required"]
	r.verdict == "unreadable"
}

test_policy_reviewed_on_invalid if {
	p := fixture.with_field(fixture.policy, {"reviewedOn": "not a date"})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["policy/reviewed-on-invalid"]
	r.verdict == "unreadable"
}

test_policy_reviewed_in_future if {
	p := fixture.with_field(fixture.policy, {"reviewedOn": "2026-12-01"})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["policy/reviewed-in-future"]
	r.verdict == "unreadable"
}

test_policy_owner_required if {
	p := fixture.with_field(fixture.policy, {"owner": ""})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["policy/owner-required"]
	r.verdict == "unreadable"
}

test_policy_review_window_invalid if {
	p := fixture.with_field(fixture.policy, {"reviewWindowDays": 0})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["policy/review-window-invalid"]
	r.verdict == "unreadable"
}

# --- the risk matrix at the gate ------------------------------------------------------

test_matrix_must_be_array if {
	p := fixture.with_field(fixture.policy, {"releaseRiskMatrix": null})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["matrix/must-be-array"]
	r.verdict == "unreadable"
}

test_matrix_row_must_be_object if {
	p := fixture.with_field(fixture.policy, {"releaseRiskMatrix": array.concat(fixture.policy.releaseRiskMatrix, ["release/2026.12"])})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["matrix/row-must-be-object"]
	r.verdict == "unreadable"
}

test_matrix_release_required if {
	p := fixture.with_matrix_field(fixture.policy, "release/2026.11", {"release": ""})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["matrix/release-required"]
	r.verdict == "unreadable"
}

test_matrix_risk_required if {
	p := fixture.with_matrix_field(fixture.policy, "release/2026.11", {"risk": ""})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["matrix/risk-required"]
	r.verdict == "unreadable"
}

test_matrix_decision_required if {
	p := fixture.with_matrix_field(fixture.policy, "release/2026.11", {"decision": ""})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["matrix/decision-required"]
	r.verdict == "unreadable"
}

test_matrix_reviewed_on_invalid if {
	p := fixture.with_matrix_field(fixture.policy, "release/2026.11", {"reviewedOn": "not a date"})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["matrix/reviewed-on-invalid"]
	r.verdict == "unreadable"
}

test_matrix_release_duplicate if {
	p := fixture.add_matrix_row(fixture.policy, {
		"release": "release/2026.11",
		"risk": "medium",
		"decision": "release-branch-earned",
		"reviewedOn": "2026-10-12",
	})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["matrix/release-duplicate"]
	r.verdict == "unreadable"
}

# --- the promotion ledger at the gate ---------------------------------------------------

test_ledger_must_be_array if {
	p := fixture.with_field(fixture.policy, {"promotionLedger": null})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["ledger/must-be-array"]
	r.verdict == "unreadable"
}

test_ledger_row_must_be_object if {
	p := fixture.with_field(fixture.policy, {"promotionLedger": array.concat(fixture.policy.promotionLedger, ["release/2026.09"])})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["ledger/row-must-be-object"]
	r.verdict == "unreadable"
}

test_ledger_release_required if {
	p := fixture.with_ledger_field(fixture.policy, "release/2026.10", {"release": ""})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["ledger/release-required"]
	r.verdict == "unreadable"
}

test_ledger_promoted_on_invalid if {
	p := fixture.with_ledger_field(fixture.policy, "release/2026.10", {"promotedOn": "not a date"})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["ledger/promoted-on-invalid"]
	r.verdict == "unreadable"
}

test_ledger_retire_within_invalid if {
	p := fixture.with_ledger_field(fixture.policy, "release/2026.10", {"retireWithinDays": 0})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["ledger/retire-within-invalid"]
	r.verdict == "unreadable"
}

test_ledger_release_duplicate if {
	p := fixture.add_ledger_row(fixture.policy, {
		"release": "release/2026.10",
		"promotedOn": "2026-10-04",
		"retireWithinDays": 3,
	})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["ledger/release-duplicate"]
	r.verdict == "unreadable"
}

# --- the join: both documents, one repository -----------------------------------------------

test_gate_repository_mismatch if {
	p := fixture.with_field(fixture.policy, {"repository": "storefront/legacy"})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["gate/repository-mismatch"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

# --- the drifts, named ------------------------------------------------------------------------

# (1) The unearned release branch.
test_release_unearned_bites_exactly_once if {
	p := fixture.without_matrix_row(fixture.policy, "release/2026.11")
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["gate/release-unearned"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

test_release_unearned_finding_names_the_branch if {
	p := fixture.without_matrix_row(fixture.policy, "release/2026.11")
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	some f in r.findings
	f.rule == "gate/release-unearned"
	contains(f.message, "release/2026.11")
}

test_release_unearned_card_renders_drifts if {
	p := fixture.without_matrix_row(fixture.policy, "release/2026.11")
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	card(r, "release/2026.11").verdict == "drifts"
	card(r, "release/2026.11").detail == "release branch with no risk-matrix row to earn it (inventory.yaml, policy.yaml)"
}

# (2) The promoted release branch alive past its retirement clock.
test_release_past_retirement_bites_exactly_once if {
	e := fixture.with_branch_field(fixture.inventory, "release/2026.10", {"retiredOn": null})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	not r.valid
	error_rules(r)["gate/release-past-retirement"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

test_release_past_retirement_finding_names_the_branch if {
	e := fixture.with_branch_field(fixture.inventory, "release/2026.10", {"retiredOn": null})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	some f in r.findings
	f.rule == "gate/release-past-retirement"
	contains(f.message, "release/2026.10")
}

test_release_past_retirement_card_renders_drifts if {
	e := fixture.with_branch_field(fixture.inventory, "release/2026.10", {"retiredOn": null})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	card(r, "release/2026.10").verdict == "drifts"
	card(r, "release/2026.10").detail == "release branch alive past its retirement clock, promoted 2026-10-03 (inventory.yaml, policy.yaml)"
}

# (3) The review branch older than the declared window.
test_review_branch_aging_bites_exactly_once if {
	e := fixture.with_branch_field(fixture.inventory, "feature/invoice-attachments", {"createdOn": "2026-10-01"})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	not r.valid
	error_rules(r)["gate/review-branch-aging"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

test_review_branch_aging_finding_names_the_branch if {
	e := fixture.with_branch_field(fixture.inventory, "feature/invoice-attachments", {"createdOn": "2026-10-01"})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	some f in r.findings
	f.rule == "gate/review-branch-aging"
	contains(f.message, "feature/invoice-attachments")
}

test_review_branch_aging_card_renders_drifts if {
	e := fixture.with_branch_field(fixture.inventory, "feature/invoice-attachments", {"createdOn": "2026-10-01"})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	card(r, "feature/invoice-attachments").verdict == "drifts"
	card(r, "feature/invoice-attachments").detail == "review branch, 19 day(s) old against the 14-day review window (inventory.yaml, policy.yaml)"
}

# (4) The direct merge onto the trunk.
test_trunk_merge_direct_bites_exactly_once if {
	e := fixture.add_merge(fixture.inventory, {
		"merge": "m-0355",
		"into": "main",
		"from": "hotfix/webhook-timeout",
		"mergedOn": "2026-10-20",
		"via": "direct",
	})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	not r.valid
	error_rules(r)["gate/trunk-merge-direct"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

test_trunk_merge_direct_finding_names_the_merge if {
	e := fixture.add_merge(fixture.inventory, {
		"merge": "m-0355",
		"into": "main",
		"from": "hotfix/webhook-timeout",
		"mergedOn": "2026-10-20",
		"via": "direct",
	})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	some f in r.findings
	f.rule == "gate/trunk-merge-direct"
	contains(f.message, "m-0355")
}

test_trunk_merge_direct_card_renders_drifts if {
	e := fixture.add_merge(fixture.inventory, {
		"merge": "m-0355",
		"into": "main",
		"from": "hotfix/webhook-timeout",
		"mergedOn": "2026-10-20",
		"via": "direct",
	})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	card(r, "main").verdict == "drifts"
	card(r, "main").detail == "the trunk took a direct merge — merges land by pull request only (inventory.yaml)"
}

# (5) The merge onto a retired branch.
test_merge_onto_retired_bites_exactly_once if {
	e := fixture.add_merge(fixture.inventory, {
		"merge": "m-0356",
		"into": "release/2026.10",
		"from": "hotfix/invoice-tax-rate",
		"mergedOn": "2026-10-08",
		"via": "pull-request",
		"pr": 8879,
	})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	not r.valid
	error_rules(r)["gate/merge-onto-retired"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

test_merge_onto_retired_finding_names_the_merge if {
	e := fixture.add_merge(fixture.inventory, {
		"merge": "m-0356",
		"into": "release/2026.10",
		"from": "hotfix/invoice-tax-rate",
		"mergedOn": "2026-10-08",
		"via": "pull-request",
		"pr": 8879,
	})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	some f in r.findings
	f.rule == "gate/merge-onto-retired"
	contains(f.message, "m-0356")
}

test_merge_onto_retired_card_renders_drifts if {
	e := fixture.add_merge(fixture.inventory, {
		"merge": "m-0356",
		"into": "release/2026.10",
		"from": "hotfix/invoice-tax-rate",
		"mergedOn": "2026-10-08",
		"via": "pull-request",
		"pr": 8879,
	})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	card(r, "release/2026.10").verdict == "drifts"
	card(r, "release/2026.10").detail == "release branch retired on 2026-10-05, still receiving merges (inventory.yaml, policy.yaml)"
}

# (6) The promotion naming a release the inventory never carried.
test_promotion_release_unknown_bites_exactly_once if {
	p := fixture.add_ledger_row(fixture.policy, {
		"release": "release/2026.09",
		"promotedOn": "2026-10-03",
		"retireWithinDays": 2,
	})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	not r.valid
	error_rules(r)["gate/promotion-release-unknown"]
	count(r.findings) == 1
	r.verdict == "drifts"
}

test_promotion_release_unknown_finding_names_the_release if {
	p := fixture.add_ledger_row(fixture.policy, {
		"release": "release/2026.09",
		"promotedOn": "2026-10-03",
		"retireWithinDays": 2,
	})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	some f in r.findings
	f.rule == "gate/promotion-release-unknown"
	contains(f.message, "release/2026.09")
}

# An uncarried matrix row is availability, not drift: a risk-matrix
# row for a release the inventory does not carry is a decision on
# file — deferred or refused — and never bites.
test_uncarried_matrix_row_is_not_a_finding if {
	p := fixture.add_matrix_row(fixture.policy, {
		"release": "release/2026.12",
		"risk": "medium",
		"decision": "deferred",
		"reviewedOn": "2026-10-19",
	})
	r := trunk.gate with input as fixture.gate_input(fixture.inventory, p)
	r.valid == true
	count(r.findings) == 0
	r.verdict == "consistent"
}

# --- the gate re-reports the inventory's own findings ----------------------------------------

test_gate_fails_on_an_unprotected_trunk if {
	e := fixture.with_branch_field(fixture.inventory, "main", {"protected": false})
	r := trunk.gate with input as fixture.gate_input(e, fixture.policy)
	not r.valid
	error_rules(r)["trunk/protected-required"]
	r.verdict == "unreadable"
}

test_gate_fails_on_an_inventory_it_cannot_read_at_all if {
	r := trunk.gate with input as {
		"inventory": "not an object",
		"policy": fixture.policy,
		"today": fixture.today,
	}
	not r.valid
	error_rules(r)["inventory/missing"]
	r.verdict == "unreadable"
}
