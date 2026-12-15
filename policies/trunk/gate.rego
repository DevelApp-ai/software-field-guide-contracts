# Trunk and release-branch conformance gate — The Software Field
# Guide, issue #121.
#
# The inventory validated alone proves the topology is readable; the
# gate is where the branching chapter's disciplines must hold. Two
# recorded documents meet here: the branch inventory (the
# repository's branches and the merges its history keeps) and the
# trunk policy (the declared review window, the release risk matrix
# that earns each release branch, and the promotion ledger with the
# retirement clock each promotion starts). The drifts the gate knows
# by name: a release branch no risk-matrix row earns — a release
# branch is a decision on file, not a cut on a whim; a promoted
# release branch still alive past its retirement clock — promotion
# windows that close while the branch stays open are drift; a review
# branch older than the declared review window — a review branch
# that outlives its window is a de facto trunk; a direct merge onto
# the trunk — trunk merges ride pull requests, so history keeps an
# identity; a retired release branch still receiving merges —
# history being edited; and a promotion ledger naming a release the
# inventory never carried — currency nobody minted. What also fails
# the gate is a document the gate cannot read — a policy with broken
# stamps or shapes is a question the gate refuses to answer on its
# own inputs. The verdict ladder separates the failures honestly:
# unreadable (a document is malformed), drifts (only join drifts),
# consistent. The cards render the whole topology: one card per
# inventory branch, verdict by the join. A risk-matrix row for a
# release the inventory does not carry is a decision on file, not a
# drift — availability is not a failure.
#
# Input (JSON): {"inventory": {...}, "policy": {...},
#                "today": "YYYY-MM-DD", "inventoryFile": "...",
#                "policyFile": "..."}
# Result:       {"valid": bool, "findings": [...], "cards": [...], "verdict": "..."}
package trunk

import rego.v1

import data.trunk.lib

# --- entrypoint -------------------------------------------------------------

gate := result if {
	fs := sort([f | some f in gate_findings])
	result := {
		"valid": count([f | f := fs[_]; f.severity == "error"]) == 0,
		"findings": fs,
		"cards": advice_cards,
		"verdict": gate_verdict(fs),
	}
}

gate_findings := (((((((((((validate_findings | g_policy_missing) | g_policy_stamps) | g_policy_window) | g_matrix_shape) | g_ledger_shape) | g_repository_mismatch) | g_release_unearned) | g_release_past_retirement) | g_review_aging) | g_trunk_direct) | g_merge_onto_retired) | g_promotion_unknown

# --- findings: the trunk policy at the gate --------------------------------------

g_policy_missing contains finding if {
	not is_object(policy_doc)
	finding := {
		"severity": "error",
		"rule": "policy/missing",
		"message": "the trunk policy is required at the gate: pass it as input.policy — the review window, the risk matrix, and the promotion ledger are the platform's declared word",
		"path": "$.policy",
	}
}

g_policy_stamps contains finding if {
	is_object(policy_doc)
	not is_positive_integer(object.get(policy_doc, "version", null))
	finding := {
		"severity": "error",
		"rule": "policy/version-required",
		"message": sprintf("the trunk policy must carry a version (a positive integer): a policy nobody can pin is a wiki page, not a word (%s)", [policy_file]),
		"path": "$.policy.version",
	}
}

g_policy_stamps contains finding if {
	is_object(policy_doc)
	not lib.is_nonempty_string(policy_repository)
	finding := {
		"severity": "error",
		"rule": "policy/repository-required",
		"message": sprintf("the trunk policy must name the repository it governs: the repository is the join key the inventory is judged against (%s)", [policy_file]),
		"path": "$.policy.repository",
	}
}

g_policy_stamps contains finding if {
	is_object(policy_doc)
	not lib.is_valid_date(policy_reviewed_on)
	finding := {
		"severity": "error",
		"rule": "policy/reviewed-on-invalid",
		"message": sprintf("the trunk policy must carry the day it was reviewed as a real YYYY-MM-DD date: a discipline nobody re-reads is a poster, not a policy (%s)", [policy_file]),
		"path": "$.policy.reviewedOn",
	}
}

g_policy_stamps contains finding if {
	is_object(policy_doc)
	not lib.is_nonempty_string(policy_owner)
	finding := {
		"severity": "error",
		"rule": "policy/owner-required",
		"message": sprintf("the trunk policy must name an owner: the day a branch outlives its window, somebody has to answer for it (%s)", [policy_file]),
		"path": "$.policy.owner",
	}
}

g_policy_stamps contains finding if {
	is_object(policy_doc)
	lib.is_valid_date(policy_reviewed_on)
	lib.is_valid_date(today_date)
	lib.date_to_days(policy_reviewed_on) > lib.date_to_days(today_date)
	finding := {
		"severity": "error",
		"rule": "policy/reviewed-in-future",
		"message": sprintf("the trunk policy carries a reviewedOn date in the future: a review that has not happened is not a review (%s)", [policy_file]),
		"path": "$.policy.reviewedOn",
	}
}

# --- findings: the review window ---------------------------------------------------

g_policy_window contains finding if {
	is_object(policy_doc)
	not is_positive_integer(review_window_days)
	finding := {
		"severity": "error",
		"rule": "policy/review-window-invalid",
		"message": sprintf("the trunk policy must declare a review window as a whole number of days (reviewWindowDays): an unbounded review window is a queue with a poster on it (%s)", [policy_file]),
		"path": "$.policy.reviewWindowDays",
	}
}

# --- findings: the risk matrix at the gate --------------------------------------------

g_matrix_shape contains finding if {
	is_object(policy_doc)
	not is_array(object.get(policy_doc, "releaseRiskMatrix", null))
	finding := {
		"severity": "error",
		"rule": "matrix/must-be-array",
		"message": sprintf("the policy's release risk matrix must be an array of decision rows — an empty matrix forbids every release branch, a missing one is a question (%s)", [policy_file]),
		"path": "$.policy.releaseRiskMatrix",
	}
}

g_matrix_shape contains finding if {
	is_object(policy_doc)
	is_array(object.get(policy_doc, "releaseRiskMatrix", null))
	some x in object.get(policy_doc, "releaseRiskMatrix", [])
	not is_object(x)
	finding := {
		"severity": "error",
		"rule": "matrix/row-must-be-object",
		"message": sprintf("every risk-matrix row must be an object: {release, risk, decision, reviewedOn} (%s)", [policy_file]),
		"path": "$.policy.releaseRiskMatrix",
	}
}

g_matrix_shape contains finding if {
	some x in matrix_rows
	not lib.is_nonempty_string(matrix_release(x))
	finding := {
		"severity": "error",
		"rule": "matrix/release-required",
		"message": sprintf("every risk-matrix row must name the release branch it earns: a decision for no branch is a memo, not a matrix entry (%s)", [policy_file]),
		"path": "$.policy.releaseRiskMatrix",
	}
}

g_matrix_shape contains finding if {
	some x in matrix_rows
	not lib.is_nonempty_string(matrix_risk(x))
	finding := {
		"severity": "error",
		"rule": "matrix/risk-required",
		"message": sprintf("every risk-matrix row must declare its risk: the risk is why the release branch was worth earning (%s)", [policy_file]),
		"path": "$.policy.releaseRiskMatrix",
	}
}

g_matrix_shape contains finding if {
	some x in matrix_rows
	not lib.is_nonempty_string(matrix_decision(x))
	finding := {
		"severity": "error",
		"rule": "matrix/decision-required",
		"message": sprintf("every risk-matrix row must record its decision: earned, deferred, or refused — a row that decides nothing is paperwork (%s)", [policy_file]),
		"path": "$.policy.releaseRiskMatrix",
	}
}

g_matrix_shape contains finding if {
	some x in matrix_rows
	not lib.is_valid_date(matrix_reviewed_on(x))
	finding := {
		"severity": "error",
		"rule": "matrix/reviewed-on-invalid",
		"message": sprintf("every risk-matrix row must carry the day the decision was made as a real YYYY-MM-DD date: decisions are dated like everything else (%s)", [policy_file]),
		"path": "$.policy.releaseRiskMatrix",
	}
}

g_matrix_shape contains finding if {
	some x in matrix_rows
	lib.is_nonempty_string(matrix_release(x))
	count([y | some y in matrix_rows; matrix_release(y) == matrix_release(x)]) > 1
	finding := {
		"severity": "error",
		"rule": "matrix/release-duplicate",
		"message": sprintf("the risk matrix carries more than one row for '%v': one release, one decision — the second row is the first one's appeal (%s)", [matrix_release(x), policy_file]),
		"path": "$.policy.releaseRiskMatrix",
	}
}

# --- findings: the promotion ledger at the gate --------------------------------------------

g_ledger_shape contains finding if {
	is_object(policy_doc)
	not is_array(object.get(policy_doc, "promotionLedger", null))
	finding := {
		"severity": "error",
		"rule": "ledger/must-be-array",
		"message": sprintf("the policy's promotion ledger must be an array of promotion rows — an empty ledger promotes nothing, a missing one is a question (%s)", [policy_file]),
		"path": "$.policy.promotionLedger",
	}
}

g_ledger_shape contains finding if {
	is_object(policy_doc)
	is_array(object.get(policy_doc, "promotionLedger", null))
	some p in object.get(policy_doc, "promotionLedger", [])
	not is_object(p)
	finding := {
		"severity": "error",
		"rule": "ledger/row-must-be-object",
		"message": sprintf("every promotion row must be an object: {release, promotedOn, retireWithinDays} (%s)", [policy_file]),
		"path": "$.policy.promotionLedger",
	}
}

g_ledger_shape contains finding if {
	some p in ledger_rows
	not lib.is_nonempty_string(ledger_release(p))
	finding := {
		"severity": "error",
		"rule": "ledger/release-required",
		"message": sprintf("every promotion row must name the release it promoted: a promotion for no branch is a ceremony without a candidate (%s)", [policy_file]),
		"path": "$.policy.promotionLedger",
	}
}

g_ledger_shape contains finding if {
	some p in ledger_rows
	not lib.is_valid_date(ledger_promoted_on(p))
	finding := {
		"severity": "error",
		"rule": "ledger/promoted-on-invalid",
		"message": sprintf("every promotion row must carry the day it promoted as a real YYYY-MM-DD date: the retirement clock starts on that day (%s)", [policy_file]),
		"path": "$.policy.promotionLedger",
	}
}

g_ledger_shape contains finding if {
	some p in ledger_rows
	not is_positive_integer(ledger_retire_within(p))
	finding := {
		"severity": "error",
		"rule": "ledger/retire-within-invalid",
		"message": sprintf("every promotion row must declare a whole-number retirement window in days (retireWithinDays): a promotion with no retirement clock is a branch that never leaves (%s)", [policy_file]),
		"path": "$.policy.promotionLedger",
	}
}

g_ledger_shape contains finding if {
	some p in ledger_rows
	lib.is_nonempty_string(ledger_release(p))
	count([q | some q in ledger_rows; ledger_release(q) == ledger_release(p)]) > 1
	finding := {
		"severity": "error",
		"rule": "ledger/release-duplicate",
		"message": sprintf("the promotion ledger carries more than one row for '%v': one release, one promotion, one clock (%s)", [ledger_release(p), policy_file]),
		"path": "$.policy.promotionLedger",
	}
}

# --- the join: the documents must speak for the same repository ---------------------------

g_repository_mismatch contains finding if {
	is_object(inventory_doc)
	is_object(policy_doc)
	lib.is_nonempty_string(inventory_repository)
	lib.is_nonempty_string(policy_repository)
	policy_repository != inventory_repository
	finding := {
		"severity": "error",
		"rule": "gate/repository-mismatch",
		"message": sprintf("the trunk policy governs '%v', but the inventory speaks for '%v': a policy and an inventory for different repositories cannot judge each other's branches (%s, %s)", [policy_repository, inventory_repository, policy_file, inventory_file]),
		"path": "$.policy.repository",
	}
}

# --- the drifts, named ------------------------------------------------------------

# (1) The unearned release branch: a release branch exists because a
# risk-matrix row said the release was worth a branch — the decision
# on file earns the cut. A release branch no matrix row names is a
# cut on a whim, and the gate refuses it citing both documents.
g_release_unearned contains finding if {
	is_object(policy_doc)
	is_array(object.get(policy_doc, "releaseRiskMatrix", null))
	some b in branch_rows
	branch_unearned(b)
	finding := {
		"severity": "error",
		"rule": "gate/release-unearned",
		"message": sprintf("the release branch '%v' is earned by no risk-matrix row: a release branch is a decision on file, not a cut on a whim (%s, %s)", [branch_name(b), inventory_file, policy_file]),
		"path": "$.inventory.branches",
	}
}

# (2) The release branch past its retirement: the promotion ledger
# starts a clock the day a release is promoted, and the branch must
# be retired inside it. A promoted branch still alive after the
# window closed is drift the gate names, citing the promotion.
g_release_past_retirement contains finding if {
	some b in branch_rows
	branch_past_retirement(b)
	some p in ledger_rows
	ledger_release(p) == branch_name(b)
	finding := {
		"severity": "error",
		"rule": "gate/release-past-retirement",
		"message": sprintf("the release branch '%v' was promoted on %v with a %v-day retirement clock and is still alive: the window closed, the branch stays — promotion windows that close while the branch stays open are drift (%s, %s)", [branch_name(b), ledger_promoted_on(p), ledger_retire_within(p), inventory_file, policy_file]),
		"path": "$.inventory.branches",
	}
}

# (3) The aging review branch: the policy declares how long a review
# branch may live, and a branch that outlives its window is a de
# facto trunk — long-lived review branches are where unbisectable
# drift goes to hide.
g_review_aging contains finding if {
	some b in branch_rows
	branch_aging(b)
	finding := {
		"severity": "error",
		"rule": "gate/review-branch-aging",
		"message": sprintf("the review branch '%v' is %v day(s) old against the %v-day review window: a review branch that outlives its window is a de facto trunk (%s, %s)", [branch_name(b), branch_age(b), review_window_days, inventory_file, policy_file]),
		"path": "$.inventory.branches",
	}
}

# (4) The direct trunk merge: the trunk takes merges by pull request
# only, so every landing keeps an identity a reviewer can pull up. A
# direct push onto the trunk is review nobody can replay.
g_trunk_direct contains finding if {
	some b in branch_rows
	trunk_direct_merge(b)
	some m in merges_into(branch_name(b))
	merge_via(m) == "direct"
	finding := {
		"severity": "error",
		"rule": "gate/trunk-merge-direct",
		"message": sprintf("the merge '%v' landed on the trunk '%v' by direct push: trunk merges ride pull requests, so history keeps an identity (%s)", [merge_id(m), branch_name(b), inventory_file]),
		"path": "$.inventory.merges",
	}
}

# (5) The merge onto a retired branch: retirement is a promise the
# history must keep — once a release branch is retired, no merge may
# land on it. A merge dated after the retirement is history being
# edited.
g_merge_onto_retired contains finding if {
	some b in branch_rows
	branch_retired_merges(b)
	some m in merges_into(branch_name(b))
	merge_after_retirement(m)
	finding := {
		"severity": "error",
		"rule": "gate/merge-onto-retired",
		"message": sprintf("the merge '%v' landed on '%v' on %v, after the branch retired on %v: a retired release branch still receiving merges is history being edited (%s)", [merge_id(m), merge_into(m), merge_merged_on(m), branch_retired_on(b), inventory_file]),
		"path": "$.inventory.merges",
	}
}

# (6) The unknown promotion: the promotion ledger names a release
# the inventory never carried. A promotion for a branch that never
# existed is currency nobody minted.
g_promotion_unknown contains finding if {
	some p in ledger_rows
	lib.is_nonempty_string(ledger_release(p))
	not branch_carried(ledger_release(p))
	finding := {
		"severity": "error",
		"rule": "gate/promotion-release-unknown",
		"message": sprintf("the promotion ledger names the release '%v', which the inventory never carried: a promotion for a branch that never existed is currency nobody minted (%s, %s)", [ledger_release(p), policy_file, inventory_file]),
		"path": "$.policy.promotionLedger",
	}
}

# --- the cards: the branch board ------------------------------------------------------

# The board: one card per inventory branch, verdict by the join —
# the drift booleans color their own branch, everything else renders
# consistent. Only a topology the gate can read renders: shape
# findings are findings, not cards.
advice_cards := [branch_card(b) |
	some b in branch_rows
] if cards_renderable

advice_cards := [] if not cards_renderable

cards_renderable if {
	count([f | some f in gate_findings; not startswith(f.rule, "gate/")]) == 0
}

branch_card(b) := {
	"area": "branch",
	"item": branch_name(b),
	"verdict": branch_card_verdict(b),
	"detail": branch_card_detail(b),
}

branch_card_verdict(b) := "drifts" if branch_drifts(b)

branch_card_verdict(b) := "consistent" if not branch_drifts(b)

# The trunk: a direct merge is the one drift that can color it.
branch_card_detail(b) := sprintf("the trunk took a direct merge — merges land by pull request only (%s)", [inventory_file]) if {
	branch_kind(b) == "trunk"
	trunk_direct_merge(b)
}

branch_card_detail(b) := sprintf("protected trunk, %v merge(s) recorded, all by pull request (%s)", [count(merges_into(branch_name(b))), inventory_file]) if {
	branch_kind(b) == "trunk"
	not trunk_direct_merge(b)
}

# The review branches: age against the declared window, in days.
branch_card_detail(b) := sprintf("review branch, %v day(s) old against the %v-day review window (%s, %s)", [branch_age(b), review_window_days, inventory_file, policy_file]) if {
	branch_kind(b) == "review"
	branch_aging(b)
}

branch_card_detail(b) := sprintf("review branch, %v day(s) old inside the %v-day review window (%s, %s)", [branch_age(b), review_window_days, inventory_file, policy_file]) if {
	branch_kind(b) == "review"
	not branch_aging(b)
}

# The retired release branches: retirement kept or history edited.
branch_card_detail(b) := sprintf("release branch retired on %v, still receiving merges (%s, %s)", [branch_retired_on(b), inventory_file, policy_file]) if {
	branch_kind(b) == "release"
	branch_retired(b)
	branch_retired_merges(b)
}

branch_card_detail(b) := sprintf("release branch, retired on %v (%s, %s)", [branch_retired_on(b), inventory_file, policy_file]) if {
	branch_kind(b) == "release"
	branch_retired(b)
	not branch_retired_merges(b)
}

# The living release branches: earned by the matrix, and either
# inside the retirement clock or past it.
branch_card_detail(b) := sprintf("release branch with no risk-matrix row to earn it (%s, %s)", [inventory_file, policy_file]) if {
	branch_kind(b) == "release"
	not branch_retired(b)
	branch_unearned(b)
}

branch_card_detail(b) := sprintf("release branch alive past its retirement clock, promoted %v (%s, %s)", [promotion_date_for(b), inventory_file, policy_file]) if {
	branch_kind(b) == "release"
	not branch_retired(b)
	not branch_unearned(b)
	branch_past_retirement(b)
}

branch_card_detail(b) := sprintf("release branch earned by a risk-matrix row, awaiting promotion (%s, %s)", [inventory_file, policy_file]) if {
	branch_kind(b) == "release"
	not branch_retired(b)
	not branch_unearned(b)
	not branch_past_retirement(b)
}

# --- the verdict ladder ---------------------------------------------------------------

# The conformance ladder, honest about what each rung means: a
# document the gate cannot read is a question the gate refuses to
# answer; drifts are conformance failures the repository must fix
# before its next release is believed; a topology whose trunk is
# protected and singular, whose review branches land inside the
# window, and whose release branches are earned, retired on time,
# and left alone in retirement is consistent.
gate_verdict(fs) := "unreadable" if {
	some f in fs
	not startswith(f.rule, "gate/")
}

gate_verdict(fs) := "drifts" if {
	count([f | some f in fs; not startswith(f.rule, "gate/")]) == 0
	count(fs) > 0
}

gate_verdict(fs) := "consistent" if {
	count(fs) == 0
}
