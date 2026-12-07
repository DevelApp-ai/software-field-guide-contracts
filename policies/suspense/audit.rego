# Reconciliation and suspense ledger conformance audit — The
# Software Field Guide, issue #120.
#
# The composed entry point for the browser playground and any caller
# that wants the whole answer in one evaluation: the suspense export
# validated (its stamps, its two lists, every envelope, the
# watermark honored, quarantine separated from suspense) and the day
# judged at the gate (the closing record's identity closing against
# the export's rows, the ledger's restatements scoped by recorded
# entries) — one verdict, one findings list, the reconciliation board
# alongside. The findings of the two analyzers are sets, so a shared
# condition (input nobody can read, an export that is not there, an
# anchor date that is not a date) is reported once, not twice.
#
# Input (JSON): {"export": {...}, "closing": {...}, "ledger": {...},
#                "today": "YYYY-MM-DD", "exportFile": "...",
#                "closingFile": "...", "ledgerFile": "..."}
# Result:       {"valid": bool, "findings": [...], "cards": [...], "verdict": "..."}
package suspense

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
