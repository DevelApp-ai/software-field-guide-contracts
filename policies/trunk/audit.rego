# Trunk and release-branch conformance audit — The Software Field
# Guide, issue #121.
#
# The composed entry point for the browser playground and any caller
# that wants the whole answer in one evaluation: the branch
# inventory validated (its stamps, its branches named and kinded
# once, the trunk singular and protected, every merge placed and
# dated on a declared lane) and the repository judged at the gate
# (the review window honored, every release branch earned by the
# risk matrix, promotions retired inside their clocks, the trunk
# merged only by pull request, retirement kept) — one verdict, one
# findings list, the branch board alongside. The findings of the two
# analyzers are sets, so a shared condition (input nobody can read,
# an inventory that is not there, an anchor date that is not a date)
# is reported once, not twice.
#
# Input (JSON): {"inventory": {...}, "policy": {...},
#                "today": "YYYY-MM-DD", "inventoryFile": "...",
#                "policyFile": "..."}
# Result:       {"valid": bool, "findings": [...], "cards": [...], "verdict": "..."}
package trunk

import rego.v1

# --- entrypoint -------------------------------------------------------------

audit := result if {
	fs := sort([f | some f in audit_findings])
	result := {
		"valid": count([f | f := fs[_]; f.severity == "error"]) == 0,
		"findings": fs,
		"cards": advice_cards,
		"verdict": gate_verdict(fs),
	}
}

audit_findings := validate_findings | gate_findings
