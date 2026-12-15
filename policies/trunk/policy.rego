# The branch inventory validated alone — The Software Field Guide,
# issue #121.
#
# Every finding below judges ONE document: the recorded export of the
# repository's branch topology. The branching chapter's disciplines
# are checkable facts a reviewer is supposed to verify at every
# release: the inventory names its repository and the day it was cut,
# every branch is named once and kinded honestly (trunk, release, or
# review — the chapter's three kinds, no fourth), the review and
# release branches name the branch they were cut from, every clock is
# a real day that neither runs backwards nor reports the future, the
# trunk is exactly one and it is protected, and every merge the
# history keeps rides a declared lane with its identity intact — a
# pull-request merge carries its PR number, a direct merge is the
# drift the gate names, but a merge nobody can date or place is a
# question the gate refuses to answer. The validator is honest about
# what it models: it judges the recorded export, never the
# version-control service, and the base each branch names is recorded
# history, not a live join.
package trunk

import rego.v1

import data.trunk.lib

# --- entrypoint ----------------------------------------------------------------

validate := {
	"valid": count([f | f := validate_findings[_]; f.severity == "error"]) == 0,
	"findings": sort([f | some f in validate_findings]),
}

validate_findings := (((((((((((f_input_invalid | f_today_invalid) | f_inventory_missing) | f_inventory_stamps) | f_branches_shape) | f_branch_shape) | f_branch_duplicate) | f_trunk) | f_merges_shape) | f_merge_shape) | f_merge_duplicate) | f_merge_join) | f_merge_clocks

# --- findings: the input and the clock ------------------------------------------

f_input_invalid contains finding if {
	not is_object(input)
	finding := {
		"severity": "error",
		"rule": "input/invalid",
		"message": "input must be an object with the branch inventory as input.inventory",
		"path": "$",
	}
}

f_today_invalid contains finding if {
	is_object(input)
	not lib.is_valid_date(object.get(input, "today", null))
	finding := {
		"severity": "error",
		"rule": "input/today-invalid",
		"message": "today must be a real YYYY-MM-DD date — the clock is injected, never read",
		"path": "$.today",
	}
}

# --- findings: the inventory document and its house stamps ----------------------------

f_inventory_missing contains finding if {
	not is_object(inventory_doc)
	finding := {
		"severity": "error",
		"rule": "inventory/missing",
		"message": "the branch inventory is required: pass it as input.inventory — recorded exports only, never a live version-control call",
		"path": "$.inventory",
	}
}

f_inventory_stamps contains finding if {
	is_object(inventory_doc)
	not is_positive_integer(object.get(inventory_doc, "version", null))
	finding := {
		"severity": "error",
		"rule": "inventory/version-required",
		"message": sprintf("the inventory must carry a version (a positive integer): an export nobody can pin is a snapshot with delusions (%s)", [inventory_file]),
		"path": "$.inventory.version",
	}
}

f_inventory_stamps contains finding if {
	is_object(inventory_doc)
	not lib.is_nonempty_string(inventory_repository)
	finding := {
		"severity": "error",
		"rule": "inventory/repository-required",
		"message": sprintf("the inventory must name the repository it speaks for: the repository is the join key the trunk policy is judged against (%s)", [inventory_file]),
		"path": "$.inventory.repository",
	}
}

f_inventory_stamps contains finding if {
	is_object(inventory_doc)
	not lib.is_valid_date(exported_on)
	finding := {
		"severity": "error",
		"rule": "inventory/exported-on-invalid",
		"message": sprintf("the inventory must carry the day it was cut as a real YYYY-MM-DD date (exportedOn) (%s)", [inventory_file]),
		"path": "$.inventory.exportedOn",
	}
}

f_inventory_stamps contains finding if {
	is_object(inventory_doc)
	lib.is_valid_date(exported_on)
	lib.is_valid_date(today_date)
	lib.date_to_days(exported_on) > lib.date_to_days(today_date)
	finding := {
		"severity": "error",
		"rule": "inventory/exported-in-future",
		"message": sprintf("the inventory carries an exportedOn date in the future: evidence dated after today is evidence that has not happened (%s)", [inventory_file]),
		"path": "$.inventory.exportedOn",
	}
}

# --- findings: the branches, as shapes ----------------------------------------------

f_branches_shape contains finding if {
	is_object(inventory_doc)
	not is_array(object.get(inventory_doc, "branches", null))
	finding := {
		"severity": "error",
		"rule": "inventory/branches-must-be-array",
		"message": sprintf("the inventory's branches must be an array of branch rows (%s)", [inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_branches_shape contains finding if {
	is_object(inventory_doc)
	is_array(object.get(inventory_doc, "branches", null))
	some b in object.get(inventory_doc, "branches", [])
	not is_object(b)
	finding := {
		"severity": "error",
		"rule": "inventory/branch-must-be-object",
		"message": sprintf("every branch row must be an object: {branch, kind, base, createdOn, lastActivityOn, protected, retiredOn} (%s)", [inventory_file]),
		"path": "$.inventory.branches",
	}
}

# --- findings: the branch row --------------------------------------------------------

f_branch_shape contains finding if {
	some b in branch_rows
	not lib.is_nonempty_string(branch_name(b))
	finding := {
		"severity": "error",
		"rule": "branch/required",
		"message": sprintf("every branch row must name the branch it carries: an unnamed branch cannot be earned, aged, or retired (%s)", [inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_branch_shape contains finding if {
	some b in branch_rows
	not branch_kind_known(b)
	finding := {
		"severity": "error",
		"rule": "branch/kind-unknown",
		"message": sprintf("the branch '%v' carries a kind the branching chapter never declared: trunk, release, or review — a topology with a fourth kind is a taxonomy nobody agreed to (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_branch_shape contains finding if {
	some b in branch_rows
	branch_kind(b) in {"release", "review"}
	not lib.is_nonempty_string(branch_base(b))
	finding := {
		"severity": "error",
		"rule": "branch/base-required",
		"message": sprintf("the branch '%v' names no base: a review or release branch records the branch it was cut from — provenance is a fact, not a vibe (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_branch_shape contains finding if {
	some b in branch_rows
	not is_boolean(branch_protected(b))
	finding := {
		"severity": "error",
		"rule": "branch/protected-required",
		"message": sprintf("the branch '%v' carries no protection flag (a boolean): protection is declared, not assumed, for every branch the inventory carries (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_branch_shape contains finding if {
	some b in branch_rows
	not lib.is_valid_date(branch_created_on(b))
	finding := {
		"severity": "error",
		"rule": "branch/created-on-invalid",
		"message": sprintf("the branch '%v' carries no real createdOn date: a branch whose age cannot be computed can never outlive its window (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_branch_shape contains finding if {
	some b in branch_rows
	not lib.is_valid_date(branch_last_activity(b))
	finding := {
		"severity": "error",
		"rule": "branch/activity-on-invalid",
		"message": sprintf("the branch '%v' carries no real lastActivityOn date: an activity clock without its day is a claim, not a fact (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_branch_shape contains finding if {
	some b in branch_rows
	lib.is_valid_date(branch_created_on(b))
	lib.is_valid_date(branch_last_activity(b))
	lib.date_to_days(branch_last_activity(b)) < lib.date_to_days(branch_created_on(b))
	finding := {
		"severity": "error",
		"rule": "branch/clocks-inverted",
		"message": sprintf("the branch '%v' was last active before it was created: a row whose clocks run backwards is evidence nobody re-read (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_branch_shape contains finding if {
	some b in branch_rows
	lib.is_valid_date(branch_last_activity(b))
	lib.is_valid_date(today_date)
	lib.date_to_days(branch_last_activity(b)) > lib.date_to_days(today_date)
	finding := {
		"severity": "error",
		"rule": "branch/activity-in-future",
		"message": sprintf("the branch '%v' was last active after today: activity that has not happened is not evidence (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_branch_shape contains finding if {
	some b in branch_rows
	branch_retired_on(b) != null
	not lib.is_valid_date(branch_retired_on(b))
	finding := {
		"severity": "error",
		"rule": "branch/retired-on-invalid",
		"message": sprintf("the branch '%v' carries a retiredOn that is not a real YYYY-MM-DD date: retirement is dated like everything else (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_branch_shape contains finding if {
	some b in branch_rows
	lib.is_valid_date(branch_retired_on(b))
	lib.is_valid_date(branch_created_on(b))
	lib.date_to_days(branch_retired_on(b)) < lib.date_to_days(branch_created_on(b))
	finding := {
		"severity": "error",
		"rule": "branch/retired-before-created",
		"message": sprintf("the branch '%v' was retired before it was created: a retirement that predates the branch is history nobody can replay (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

# --- findings: one branch, one name ------------------------------------------------------

f_branch_duplicate contains finding if {
	some b in branch_rows
	lib.is_nonempty_string(branch_name(b))
	count([x | some x in branch_rows; branch_name(x) == branch_name(b)]) > 1
	finding := {
		"severity": "error",
		"rule": "branch/duplicate",
		"message": sprintf("the inventory carries more than one branch named '%v': a branch is one branch — one name, one kind, one row (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

# --- findings: the trunk --------------------------------------------------------------------

f_trunk contains finding if {
	is_object(inventory_doc)
	is_array(object.get(inventory_doc, "branches", null))
	count(trunk_rows) != 1
	finding := {
		"severity": "error",
		"rule": "trunk/required-one",
		"message": sprintf("the inventory must carry exactly one trunk branch: a repository without its single trunk is a topology with no spine (%s)", [inventory_file]),
		"path": "$.inventory.branches",
	}
}

f_trunk contains finding if {
	some b in branch_rows
	branch_kind(b) == "trunk"
	branch_protected(b) == false
	finding := {
		"severity": "error",
		"rule": "trunk/protected-required",
		"message": sprintf("the trunk '%v' is not protected: an unprotected trunk is a merge button nobody has to argue with (%s)", [branch_name(b), inventory_file]),
		"path": "$.inventory.branches",
	}
}

# --- findings: the merges, as shapes --------------------------------------------------------

f_merges_shape contains finding if {
	is_object(inventory_doc)
	not is_array(object.get(inventory_doc, "merges", null))
	finding := {
		"severity": "error",
		"rule": "inventory/merges-must-be-array",
		"message": sprintf("the inventory's merges must be an array of merge rows — an empty list is a quiet day, a missing one is a question (%s)", [inventory_file]),
		"path": "$.inventory.merges",
	}
}

f_merges_shape contains finding if {
	is_object(inventory_doc)
	is_array(object.get(inventory_doc, "merges", null))
	some m in object.get(inventory_doc, "merges", [])
	not is_object(m)
	finding := {
		"severity": "error",
		"rule": "merge/row-must-be-object",
		"message": sprintf("every merge row must be an object: {merge, into, from, mergedOn, via, pr} (%s)", [inventory_file]),
		"path": "$.inventory.merges",
	}
}

# --- findings: the merge row --------------------------------------------------------------------

f_merge_shape contains finding if {
	some m in merge_rows
	not lib.is_nonempty_string(merge_id(m))
	finding := {
		"severity": "error",
		"rule": "merge/required",
		"message": sprintf("every merge row must name itself: an unnamed merge cannot be cited, replayed, or audited (%s)", [inventory_file]),
		"path": "$.inventory.merges",
	}
}

f_merge_shape contains finding if {
	some m in merge_rows
	not lib.is_nonempty_string(merge_into(m))
	finding := {
		"severity": "error",
		"rule": "merge/into-required",
		"message": sprintf("every merge row must name the branch it landed on: a merge that landed nowhere is history nobody can place (%s)", [inventory_file]),
		"path": "$.inventory.merges",
	}
}

f_merge_shape contains finding if {
	some m in merge_rows
	not lib.is_nonempty_string(merge_from(m))
	finding := {
		"severity": "error",
		"rule": "merge/from-required",
		"message": sprintf("every merge row must name the branch it came from — the branch may be long deleted, but the history keeps the name (%s)", [inventory_file]),
		"path": "$.inventory.merges",
	}
}

f_merge_shape contains finding if {
	some m in merge_rows
	not merge_lane_known(m)
	finding := {
		"severity": "error",
		"rule": "merge/via-unknown",
		"message": sprintf("the merge '%v' rode a lane the chapter never declared: pull-request or direct — a third lane is a side door (%s)", [merge_id(m), inventory_file]),
		"path": "$.inventory.merges",
	}
}

f_merge_shape contains finding if {
	some m in merge_rows
	merge_via(m) == "pull-request"
	not is_positive_integer(merge_pr(m))
	finding := {
		"severity": "error",
		"rule": "merge/pr-required",
		"message": sprintf("the merge '%v' rode a pull request but carries no PR number: a pull-request merge without its identity is review nobody can pull up (%s)", [merge_id(m), inventory_file]),
		"path": "$.inventory.merges",
	}
}

# --- findings: one merge, one name ------------------------------------------------------------

f_merge_duplicate contains finding if {
	some m in merge_rows
	lib.is_nonempty_string(merge_id(m))
	count([x | some x in merge_rows; merge_id(x) == merge_id(m)]) > 1
	finding := {
		"severity": "error",
		"rule": "merge/duplicate",
		"message": sprintf("the inventory carries more than one merge named '%v': one merge, one row, one lane (%s)", [merge_id(m), inventory_file]),
		"path": "$.inventory.merges",
	}
}

# --- findings: the merge, placed and dated ------------------------------------------------------

f_merge_join contains finding if {
	some m in merge_rows
	lib.is_nonempty_string(merge_into(m))
	not branch_carried(merge_into(m))
	finding := {
		"severity": "error",
		"rule": "merge/into-unknown",
		"message": sprintf("the merge '%v' landed on '%v', which the inventory never carries: the export's history and its topology must be the same repository (%s)", [merge_id(m), merge_into(m), inventory_file]),
		"path": "$.inventory.merges",
	}
}

f_merge_join contains finding if {
	some m in merge_rows
	merge_before_branch_creation(m)
	finding := {
		"severity": "error",
		"rule": "merge/before-branch",
		"message": sprintf("the merge '%v' is dated before the branch '%v' was created: history that predates its own stage is a document nobody re-read (%s)", [merge_id(m), merge_into(m), inventory_file]),
		"path": "$.inventory.merges",
	}
}

# --- findings: the merge clocks -------------------------------------------------------------------

f_merge_clocks contains finding if {
	some m in merge_rows
	not lib.is_valid_date(merge_merged_on(m))
	finding := {
		"severity": "error",
		"rule": "merge/merged-on-invalid",
		"message": sprintf("every merge row must carry the day it landed as a real YYYY-MM-DD date: undated history is folklore (%s)", [inventory_file]),
		"path": "$.inventory.merges",
	}
}

f_merge_clocks contains finding if {
	some m in merge_rows
	lib.is_valid_date(merge_merged_on(m))
	lib.is_valid_date(today_date)
	lib.date_to_days(merge_merged_on(m)) > lib.date_to_days(today_date)
	finding := {
		"severity": "error",
		"rule": "merge/merged-in-future",
		"message": sprintf("the merge '%v' is dated after today: a merge that has not happened is not history yet (%s)", [merge_id(m), inventory_file]),
		"path": "$.inventory.merges",
	}
}
