package trunk.policy_test

import rego.v1

import data.trunk

import data.trunk.fixture

error_rules(r) := {f.rule | some f in r.findings; f.severity == "error"}

# --- the control ---------------------------------------------------------------

test_control_inventory_valid if {
	r := trunk.validate with input as fixture.validate_input(fixture.inventory)
	r.valid == true
	count(r.findings) == 0
}

test_input_must_be_object if {
	r := trunk.validate with input as [1, 2]
	not r.valid
	r.findings[0].rule == "input/invalid"
}

test_today_invalid if {
	r := trunk.validate with input as {"inventory": fixture.inventory, "today": "2026-13-01"}
	not r.valid
	error_rules(r)["input/today-invalid"]
}

# --- the inventory document and its house stamps ----------------------------------

test_inventory_missing if {
	r := trunk.validate with input as {"today": fixture.today}
	not r.valid
	error_rules(r)["inventory/missing"]
}

test_inventory_version_required if {
	e := fixture.with_field(fixture.inventory, {"version": null})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["inventory/version-required"]
}

test_inventory_repository_required if {
	e := fixture.with_field(fixture.inventory, {"repository": ""})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["inventory/repository-required"]
}

test_inventory_exported_on_invalid if {
	e := fixture.with_field(fixture.inventory, {"exportedOn": "yesterday"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["inventory/exported-on-invalid"]
}

test_inventory_exported_in_future if {
	e := fixture.with_field(fixture.inventory, {"exportedOn": "2026-12-01"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["inventory/exported-in-future"]
}

# --- the branches, as shapes -------------------------------------------------------

test_branches_must_be_array if {
	e := fixture.with_field(fixture.inventory, {"branches": "main"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["inventory/branches-must-be-array"]
}

test_branch_must_be_object if {
	e := fixture.with_field(fixture.inventory, {"branches": array.concat(fixture.inventory.branches, ["main"])})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["inventory/branch-must-be-object"]
}

# --- the branch row --------------------------------------------------------------------

test_branch_required if {
	e := fixture.with_branch_field(fixture.inventory, "feature/invoice-attachments", {"branch": ""})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/required"]
}

test_branch_kind_unknown if {
	e := fixture.with_branch_field(fixture.inventory, "feature/checkout-refactor", {"kind": "feature"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/kind-unknown"]
}

test_branch_base_required if {
	e := fixture.with_branch_field(fixture.inventory, "release/2026.11", {"base": ""})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/base-required"]
}

test_branch_protected_required if {
	e := fixture.with_branch_field(fixture.inventory, "release/2026.11", {"protected": "yes"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/protected-required"]
}

test_branch_created_on_invalid if {
	e := fixture.with_branch_field(fixture.inventory, "feature/checkout-refactor", {"createdOn": "2026/10/18"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/created-on-invalid"]
}

test_branch_activity_on_invalid if {
	e := fixture.with_branch_field(fixture.inventory, "main", {"lastActivityOn": "not a date"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/activity-on-invalid"]
}

test_branch_clocks_inverted if {
	e := fixture.with_branch_field(fixture.inventory, "feature/invoice-attachments", {"lastActivityOn": "2026-10-15"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/clocks-inverted"]
}

test_branch_activity_in_future if {
	e := fixture.with_branch_field(fixture.inventory, "main", {"lastActivityOn": "2026-12-01"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/activity-in-future"]
}

test_branch_retired_on_invalid if {
	e := fixture.with_branch_field(fixture.inventory, "release/2026.10", {"retiredOn": "soon"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/retired-on-invalid"]
}

test_branch_retired_before_created if {
	e := fixture.with_branch_field(fixture.inventory, "release/2026.10", {"retiredOn": "2026-09-01"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/retired-before-created"]
}

# --- one branch, one name ----------------------------------------------------------------

test_branch_duplicate if {
	e := fixture.with_field(fixture.inventory, {"branches": array.concat(fixture.inventory.branches, [fixture.inventory.branches[1]])})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["branch/duplicate"]
}

# --- the trunk ------------------------------------------------------------------------------

test_trunk_required_one if {
	e := fixture.without_merges_into(fixture.without_branch(fixture.inventory, "main"), "main")
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["trunk/required-one"]
}

test_trunk_protected_required if {
	e := fixture.with_branch_field(fixture.inventory, "main", {"protected": false})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["trunk/protected-required"]
}

# --- the merges, as shapes --------------------------------------------------------------------

test_merges_must_be_array if {
	e := fixture.with_field(fixture.inventory, {"merges": "none"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["inventory/merges-must-be-array"]
}

test_merge_row_must_be_object if {
	e := fixture.with_field(fixture.inventory, {"merges": array.concat(fixture.inventory.merges, ["m-0338"])})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/row-must-be-object"]
}

# --- the merge row ---------------------------------------------------------------------------

test_merge_required if {
	e := fixture.with_merge_field(fixture.inventory, "m-0350", {"merge": ""})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/required"]
}

test_merge_into_required if {
	e := fixture.with_merge_field(fixture.inventory, "m-0350", {"into": ""})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/into-required"]
}

test_merge_from_required if {
	e := fixture.with_merge_field(fixture.inventory, "m-0350", {"from": ""})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/from-required"]
}

test_merge_via_unknown if {
	e := fixture.with_merge_field(fixture.inventory, "m-0350", {"via": "sidecar"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/via-unknown"]
}

test_merge_pr_required if {
	e := fixture.with_merge_field(fixture.inventory, "m-0350", {"pr": null})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/pr-required"]
}

# --- one merge, one name ------------------------------------------------------------------------

test_merge_duplicate if {
	e := fixture.with_field(fixture.inventory, {"merges": array.concat(fixture.inventory.merges, [fixture.inventory.merges[0]])})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/duplicate"]
}

# --- the merge, placed and dated -------------------------------------------------------------------

test_merge_into_unknown if {
	e := fixture.add_merge(fixture.inventory, {
		"merge": "m-0355",
		"into": "release/2026.09",
		"from": "main",
		"mergedOn": "2026-10-19",
		"via": "pull-request",
		"pr": 8890,
	})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/into-unknown"]
}

test_merge_before_branch if {
	e := fixture.add_merge(fixture.inventory, {
		"merge": "m-0356",
		"into": "release/2026.11",
		"from": "main",
		"mergedOn": "2026-10-10",
		"via": "pull-request",
		"pr": 8891,
	})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/before-branch"]
}

# --- the merge clocks -----------------------------------------------------------------------------

test_merge_merged_on_invalid if {
	e := fixture.with_merge_field(fixture.inventory, "m-0338", {"mergedOn": "not a date"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/merged-on-invalid"]
}

test_merge_merged_in_future if {
	e := fixture.with_merge_field(fixture.inventory, "m-0338", {"mergedOn": "2026-12-01"})
	r := trunk.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["merge/merged-in-future"]
}

# --- lib parity: the date helpers are a verbatim copy of the estate lib --------------

test_epoch_is_day_zero if {
	trunk.lib.date_to_days("1970-01-01") == 0
}

test_consecutive_days if {
	trunk.lib.date_to_days("2026-10-20") - trunk.lib.date_to_days("2026-10-19") == 1
}

test_impossible_date_rejected if {
	not trunk.lib.is_valid_date("2026-02-30")
}
