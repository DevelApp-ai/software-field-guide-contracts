# The shared model for the trunk and release-branch conformance
# validator — The Software Field Guide, issue #121.
#
# Two recorded documents enter, and neither is a live VCS call: the
# BRANCH INVENTORY EXPORT (the repository's branch topology as data
# — every branch the repository carries with its kind, its base,
# its created and activity clocks, its protection flag, and its
# retirement date; and every merge the history keeps with its
# identity, its target, its day, and the lane it rode: pull request
# or direct) and the TRUNK POLICY (the branching chapter's declared
# disciplines: the review window a review branch must land inside,
# the release risk matrix that earns each release branch, and the
# promotion ledger with the retirement clock each promotion starts).
# The validator models a stated subset honestly: it judges the
# recorded exports, never the version-control service — it cannot
# know the repository's branches better than the export recorded,
# and the base each branch names is recorded history, not a live
# join (a cut from a long-deleted branch is still a true cut). Every
# accessor here guards its input before touching object fields — a
# malformed document must produce findings, never a WASM trap.
package trunk

import rego.v1

import data.trunk.lib

# --- the input documents ------------------------------------------------------

inventory_doc := v if {
	is_object(input)
	v := object.get(input, "inventory", null)
}

inventory_doc := null if not is_object(input)

policy_doc := v if {
	is_object(input)
	v := object.get(input, "policy", null)
}

policy_doc := null if not is_object(input)

# The injected clock, guarded: `today` arrives with the input and is
# never read from the wall. Accessed through this accessor so a
# malformed input (an array, a string) can never trap a builtin.
today_date := v if {
	is_object(input)
	v := object.get(input, "today", null)
}

today_date := null if not is_object(input)

# The file names the findings cite, guarded the same way: the CLI and
# the playground inject them so a finding names the document it came
# from. Absent, they degrade to the definite article — a finding still
# says which document offended, just not by file name.
inventory_file := v if {
	is_object(input)
	v := object.get(input, "inventoryFile", "the branch inventory")
}

inventory_file := "the branch inventory" if not is_object(input)

policy_file := v if {
	is_object(input)
	v := object.get(input, "policyFile", "the trunk policy")
}

policy_file := "the trunk policy" if not is_object(input)

# --- arrays and scalars, defensively --------------------------------------------

# A named array field of a document, or [] when the field is absent,
# malformed, or the document itself is not an object.
as_array(doc, key) := arr if {
	is_object(doc)
	arr := object.get(doc, key, [])
	is_array(arr)
}

as_array(doc, key) := [] if {
	is_object(doc)
	not is_array(object.get(doc, key, []))
}

as_array(doc, key) := [] if not is_object(doc)

# A positive integer — versions, windows, and retirement clocks are
# whole numbers, and a review window of zero days is no window at all.
is_positive_integer(v) if {
	is_number(v)
	v == floor(v)
	v > 0
}

# A boolean, without trusting a builtin the wasm target may not
# carry: true is true, false is false, everything else is a finding.
is_boolean(v) if v == true

is_boolean(v) if v == false

# The branch kinds the branching chapter declares, and the lanes a
# merge may ride. Anything else is a topology the gate refuses to
# guess about.
branch_kinds := {"trunk", "release", "review"}

merge_lanes := {"pull-request", "direct"}

# --- the inventory: its house stamps ----------------------------------------------

inventory_repository := object.get(inventory_doc, "repository", null)

exported_on := object.get(inventory_doc, "exportedOn", null)

# --- the inventory: the branches and the merges --------------------------------------

# Non-object rows are skipped here — shape findings name them,
# accessor rows never touch their fields.
branch_rows := [b |
	some b in as_array(inventory_doc, "branches")
	is_object(b)
]

merge_rows := [m |
	some m in as_array(inventory_doc, "merges")
	is_object(m)
]

# --- the inventory: the branch row -----------------------------------------------------

branch_name(b) := object.get(b, "branch", null)

branch_kind(b) := object.get(b, "kind", null)

branch_base(b) := object.get(b, "base", null)

branch_created_on(b) := object.get(b, "createdOn", null)

branch_last_activity(b) := object.get(b, "lastActivityOn", null)

branch_protected(b) := object.get(b, "protected", null)

branch_retired_on(b) := object.get(b, "retiredOn", null)

# A branch is retired when its row carries a real retirement date —
# present and malformed is a shape finding, not a retirement.
branch_retired(b) if {
	lib.is_valid_date(branch_retired_on(b))
}

# Positive membership helpers — the unknown-kind and unknown-lane
# findings are their negations.
branch_kind_known(b) if {
	branch_kind(b) in branch_kinds
}

merge_lane_known(m) if {
	merge_via(m) in merge_lanes
}

# The trunk rows — the spine the gate judges merges against. A
# repository carries exactly one; the count is a validation finding,
# never a guess about which one wins.
trunk_rows := [b |
	some b in branch_rows
	branch_kind(b) == "trunk"
]

# A branch the inventory carries, by name.
branch_carried(name) if {
	some b in branch_rows
	branch_name(b) == name
}

# A branch's age in days, guarded: only computed from a real
# createdOn against a real today, so a malformed row can never trap
# the calendar.
branch_age(b) := days if {
	lib.is_valid_date(branch_created_on(b))
	lib.is_valid_date(today_date)
	days := lib.date_to_days(today_date) - lib.date_to_days(branch_created_on(b))
}

# --- the inventory: the merge row --------------------------------------------------------

merge_id(m) := object.get(m, "merge", null)

merge_into(m) := object.get(m, "into", null)

merge_from(m) := object.get(m, "from", null)

merge_merged_on(m) := object.get(m, "mergedOn", null)

merge_via(m) := object.get(m, "via", null)

merge_pr(m) := object.get(m, "pr", null)

# The merges that landed on one branch, by name.
merges_into(name) := [m |
	some m in merge_rows
	merge_into(m) == name
]

# A merge dated before the branch it landed on was created: history
# that predates its own stage, inside one recorded document.
merge_before_branch_creation(m) if {
	lib.is_valid_date(merge_merged_on(m))
	some b in branch_rows
	branch_name(b) == merge_into(m)
	lib.is_valid_date(branch_created_on(b))
	lib.date_to_days(merge_merged_on(m)) < lib.date_to_days(branch_created_on(b))
}

# A merge dated after the branch it landed on retired: a retired
# release branch still receiving merges is history being edited.
merge_after_retirement(m) if {
	lib.is_valid_date(merge_merged_on(m))
	some b in branch_rows
	branch_name(b) == merge_into(m)
	lib.is_valid_date(branch_retired_on(b))
	lib.date_to_days(merge_merged_on(m)) > lib.date_to_days(branch_retired_on(b))
}

# --- the trunk policy: its house stamps and its declared disciplines ----------------------

policy_repository := object.get(policy_doc, "repository", null)

policy_reviewed_on := object.get(policy_doc, "reviewedOn", null)

policy_owner := object.get(policy_doc, "owner", null)

review_window_days := object.get(policy_doc, "reviewWindowDays", null)

# --- the trunk policy: the risk matrix and the promotion ledger -----------------------------

matrix_rows := [x |
	some x in as_array(policy_doc, "releaseRiskMatrix")
	is_object(x)
]

ledger_rows := [p |
	some p in as_array(policy_doc, "promotionLedger")
	is_object(p)
]

matrix_release(x) := object.get(x, "release", null)

matrix_risk(x) := object.get(x, "risk", null)

matrix_decision(x) := object.get(x, "decision", null)

matrix_reviewed_on(x) := object.get(x, "reviewedOn", null)

ledger_release(p) := object.get(p, "release", null)

ledger_promoted_on(p) := object.get(p, "promotedOn", null)

ledger_retire_within(p) := object.get(p, "retireWithinDays", null)

# --- the joins the gate is built on ------------------------------------------------------

# A release branch is earned when a risk-matrix row names it: the
# decision on file, not the branch's existence, makes a release
# branch legitimate.
matrix_names(release) if {
	some x in matrix_rows
	matrix_release(x) == release
}

# A promotion's retirement clock: the promotion ledger row starts
# the countdown, and the branch must be retired by its deadline.
retirement_overdue(p) if {
	lib.is_valid_date(ledger_promoted_on(p))
	is_positive_integer(ledger_retire_within(p))
	lib.is_valid_date(today_date)
	lib.date_to_days(today_date) > lib.date_to_days(ledger_promoted_on(p)) + ledger_retire_within(p)
}

# The day the promotion that names this branch was recorded — unique
# per release because the ledger's duplicate rule is a shape finding,
# and shapes the gate refuses stop the cards before this is asked.
promotion_date_for(b) := d if {
	some p in ledger_rows
	ledger_release(p) == branch_name(b)
	d := ledger_promoted_on(p)
}

# --- the per-branch drift booleans the cards are colored by ---------------------------------

# A release branch no risk-matrix row earns.
branch_unearned(b) if {
	branch_kind(b) == "release"
	lib.is_nonempty_string(branch_name(b))
	not matrix_names(branch_name(b))
}

# A promoted release branch still alive past its retirement clock.
branch_past_retirement(b) if {
	branch_kind(b) == "release"
	lib.is_nonempty_string(branch_name(b))
	not branch_retired(b)
	some p in ledger_rows
	ledger_release(p) == branch_name(b)
	retirement_overdue(p)
}

# A review branch older than the declared review window — a review
# branch that outlives its window is a de facto trunk.
branch_aging(b) if {
	branch_kind(b) == "review"
	is_positive_integer(review_window_days)
	branch_age(b) > review_window_days
}

# A direct merge onto the trunk — history without an identity.
trunk_direct_merge(b) if {
	branch_kind(b) == "trunk"
	lib.is_nonempty_string(branch_name(b))
	some m in merge_rows
	merge_into(m) == branch_name(b)
	merge_via(m) == "direct"
}

# A retired branch still receiving merges dated after its retirement.
branch_retired_merges(b) if {
	lib.is_valid_date(branch_retired_on(b))
	some m in merge_rows
	merge_into(m) == branch_name(b)
	merge_after_retirement(m)
}

branch_drifts(b) if branch_unearned(b)

branch_drifts(b) if branch_past_retirement(b)

branch_drifts(b) if branch_aging(b)

branch_drifts(b) if trunk_direct_merge(b)

branch_drifts(b) if branch_retired_merges(b)
