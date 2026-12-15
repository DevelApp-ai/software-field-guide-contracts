# Shared fixture for the trunk tests: one small, valid branching
# estate after the branching chapter's worked example — the
# storefront platform team at release time. The inventory carries
# one protected trunk (main), two review branches well inside the
# review window, one release branch earned by the risk matrix and
# awaiting promotion (release/2026.11), and one earlier release
# branch promoted on 2026-10-03 with a two-day retirement clock and
# retired exactly on time (release/2026.10). The merges the history
# keeps: two pull-request merges onto the trunk from already-deleted
# review branches, and one pull-request cut-forward merge onto the
# living release branch. The trunk policy declares a fourteen-day
# review window, the risk matrix that earns both release branches,
# and the promotion ledger with the one promotion's retirement
# clock. The dates are chosen relative to the CI anchor date
# 2026-10-20.
package trunk.fixture

import rego.v1

today := "2026-10-20"

inventory_file := "inventory.yaml"

policy_file := "policy.yaml"

inventory := {
	"repository": "storefront/platform",
	"version": 1,
	"exportedOn": "2026-10-20",
	"branches": [
		{
			"branch": "main",
			"kind": "trunk",
			"createdOn": "2025-03-01",
			"lastActivityOn": "2026-10-20",
			"protected": true,
		},
		{
			"branch": "feature/checkout-refactor",
			"kind": "review",
			"base": "main",
			"createdOn": "2026-10-18",
			"lastActivityOn": "2026-10-20",
			"protected": false,
		},
		{
			"branch": "feature/invoice-attachments",
			"kind": "review",
			"base": "main",
			"createdOn": "2026-10-16",
			"lastActivityOn": "2026-10-19",
			"protected": false,
		},
		{
			"branch": "release/2026.11",
			"kind": "release",
			"base": "main",
			"createdOn": "2026-10-12",
			"lastActivityOn": "2026-10-19",
			"protected": true,
		},
		{
			"branch": "release/2026.10",
			"kind": "release",
			"base": "main",
			"createdOn": "2026-09-10",
			"lastActivityOn": "2026-10-04",
			"protected": true,
			"retiredOn": "2026-10-05",
		},
	],
	"merges": [
		{
			"merge": "m-0338",
			"into": "main",
			"from": "feature/order-export",
			"mergedOn": "2026-10-17",
			"via": "pull-request",
			"pr": 8841,
		},
		{
			"merge": "m-0340",
			"into": "main",
			"from": "fix/card-decline-retry",
			"mergedOn": "2026-10-19",
			"via": "pull-request",
			"pr": 8867,
		},
		{
			"merge": "m-0350",
			"into": "release/2026.11",
			"from": "main",
			"mergedOn": "2026-10-18",
			"via": "pull-request",
			"pr": 8872,
		},
	],
}

policy := {
	"repository": "storefront/platform",
	"version": 1,
	"reviewedOn": "2026-10-15",
	"owner": "Platform team",
	"reviewWindowDays": 14,
	"releaseRiskMatrix": [
		{
			"release": "release/2026.11",
			"risk": "medium",
			"decision": "release-branch-earned",
			"reviewedOn": "2026-10-11",
		},
		{
			"release": "release/2026.10",
			"risk": "low",
			"decision": "release-branch-earned",
			"reviewedOn": "2026-09-08",
		},
	],
	"promotionLedger": [
		{
			"release": "release/2026.10",
			"promotedOn": "2026-10-03",
			"retireWithinDays": 2,
		},
	],
}

validate_input(inventory_doc) := {
	"inventory": inventory_doc,
	"today": today,
	"inventoryFile": inventory_file,
}

gate_input(inventory_doc, policy_doc) := {
	"inventory": inventory_doc,
	"policy": policy_doc,
	"today": today,
	"inventoryFile": inventory_file,
	"policyFile": policy_file,
}

control_input := gate_input(inventory, policy)

# --- override helpers --------------------------------------------------------
#
# The #69 lesson, applied: an array comprehension with a condition
# in the body filters, so per-element overrides go through explicit
# two-definition helpers that always answer — the row itself when it
# does not match, the patched row when it does.

# Field replacement, not merge: object.union deep-merges object values,
# so a patch that means "this object is now X" removes the key first.
replace_field(obj, patch) := object.union(object.remove(obj, object.keys(patch)), patch)

# Override one top-level field of a document.
with_field(doc, patch) := replace_field(doc, patch)

# Override one field of one branch row, by branch name.
with_branch_field(inventory_doc, branch, patch) := object.union(inventory_doc, {"branches": [branch_field_override(b, branch, patch) |
	some b in inventory_doc.branches
]})

branch_field_override(b, branch, patch) := replace_field(b, patch) if object.get(b, "branch", null) == branch

branch_field_override(b, branch, patch) := b if object.get(b, "branch", null) != branch

# Drop every row that names one branch: the branch the inventory
# never carried.
without_branch(inventory_doc, branch) := object.union(object.remove(inventory_doc, {"branches"}), {"branches": [b |
	some b in inventory_doc.branches
	b.branch != branch
]})

# Drop every merge that landed on one branch: the merges that must
# leave with the branch they landed on.
without_merges_into(inventory_doc, branch) := object.union(object.remove(inventory_doc, {"merges"}), {"merges": [m |
	some m in inventory_doc.merges
	m.into != branch
]})

# Append one merge row: the merge the history did not use to keep.
add_merge(inventory_doc, merge) := object.union(inventory_doc, {"merges": array.concat(inventory_doc.merges, [merge])})

# Override one field of one merge row, by merge id.
with_merge_field(inventory_doc, merge_id, patch) := object.union(inventory_doc, {"merges": [merge_field_override(m, merge_id, patch) |
	some m in inventory_doc.merges
]})

merge_field_override(m, merge_id, patch) := replace_field(m, patch) if object.get(m, "merge", null) == merge_id

merge_field_override(m, merge_id, patch) := m if object.get(m, "merge", null) != merge_id

# Override one field of one risk-matrix row, by release name.
with_matrix_field(policy_doc, release, patch) := object.union(policy_doc, {"releaseRiskMatrix": [matrix_field_override(x, release, patch) |
	some x in policy_doc.releaseRiskMatrix
]})

matrix_field_override(x, release, patch) := replace_field(x, patch) if object.get(x, "release", null) == release

matrix_field_override(x, release, patch) := x if object.get(x, "release", null) != release

# Drop every risk-matrix row that names one release: the decision
# the policy never made.
without_matrix_row(policy_doc, release) := object.union(object.remove(policy_doc, {"releaseRiskMatrix"}), {"releaseRiskMatrix": [x |
	some x in policy_doc.releaseRiskMatrix
	x.release != release
]})

# Append one risk-matrix row: the decision on file for a release the
# inventory need not carry.
add_matrix_row(policy_doc, row) := object.union(policy_doc, {"releaseRiskMatrix": array.concat(policy_doc.releaseRiskMatrix, [row])})

# Append one promotion-ledger row: the promotion nobody recorded.
add_ledger_row(policy_doc, row) := object.union(policy_doc, {"promotionLedger": array.concat(policy_doc.promotionLedger, [row])})

# Override one field of one promotion-ledger row, by release name.
with_ledger_field(policy_doc, release, patch) := object.union(policy_doc, {"promotionLedger": [ledger_field_override(p, release, patch) |
	some p in policy_doc.promotionLedger
]})

ledger_field_override(p, release, patch) := replace_field(p, patch) if object.get(p, "release", null) == release

ledger_field_override(p, release, patch) := p if object.get(p, "release", null) != release
