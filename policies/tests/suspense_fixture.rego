# Shared fixture for the suspense tests: one small, valid
# reconciliation estate after the deferred-matching chapter's worked
# example — the wind-turbine OEM's remote monitoring program, one
# day of telemetry ingestion. The export carries three rows held in
# suspense (two provider webhook events waiting on their turbine's
# OS registry row, one SCADA log line waiting on its master data)
# and one row already routed out as poison; the closing record's
# board says twelve rows received, accounted as seven matched,
# three suspended, one quarantined, one expired; the resolution
# ledger keeps two resolutions from earlier days with their scope
# facts on file, and one restatement that spent the first entry's
# scope. The dates are chosen relative to the CI anchor date
# 2026-10-20.
package suspense.fixture

import rego.v1

today := "2026-10-20"

export_file := "export.yaml"

closing_file := "closing.yaml"

ledger_file := "ledger.yaml"

export := {
	"dataset": "monitoring.turbine-logs",
	"version": 1,
	"exportDate": "2026-10-20",
	"exportedOn": "2026-10-20",
	"suspense": [
		{
			"row": "webhook-4411",
			"failureClass": "master-not-arrived",
			"retryCount": 3,
			"firstSeen": "2026-10-18",
			"lastAttempted": "2026-10-20",
			"ttlDays": 14,
		},
		{
			"row": "webhook-4417",
			"failureClass": "master-not-arrived",
			"retryCount": 1,
			"firstSeen": "2026-10-19",
			"lastAttempted": "2026-10-20",
			"ttlDays": 14,
		},
		{
			"row": "scada-log-2201",
			"failureClass": "master-not-arrived",
			"retryCount": 5,
			"firstSeen": "2026-10-16",
			"lastAttempted": "2026-10-20",
			"ttlDays": 21,
		},
	],
	"quarantine": [
		{
			"row": "webhook-9902",
			"failureClass": "poison.schema-mismatch",
			"quarantinedOn": "2026-10-20",
		},
	],
}

closing := {
	"dataset": "monitoring.turbine-logs",
	"version": 1,
	"date": "2026-10-20",
	"owner": "Monitoring team",
	"counts": {
		"rowsIn": 12,
		"matched": 7,
		"suspended": 3,
		"quarantined": 1,
		"expired": 1,
	},
}

ledger := {
	"dataset": "monitoring.turbine-logs",
	"version": 1,
	"entries": [
		{
			"entry": "res-0001",
			"row": "webhook-4402",
			"resolvedOn": "2026-10-17",
			"scope": {
				"keys": ["turbine-0307"],
				"window": "2026-10-10",
				"marts": ["os-configuration", "availability-rollup"],
			},
		},
		{
			"entry": "res-0002",
			"row": "scada-log-2195",
			"resolvedOn": "2026-10-19",
			"scope": {
				"keys": ["turbine-0122"],
				"window": "2026-10-14",
				"marts": ["availability-rollup"],
			},
		},
	],
	"restatements": [
		{
			"restatement": "rest-0001",
			"restatedOn": "2026-10-18",
			"entries": ["res-0001"],
		},
	],
}

validate_input(export_doc) := {
	"export": export_doc,
	"today": today,
	"exportFile": export_file,
}

gate_input(export_doc, closing_doc, ledger_doc) := {
	"export": export_doc,
	"closing": closing_doc,
	"ledger": ledger_doc,
	"today": today,
	"exportFile": export_file,
	"closingFile": closing_file,
	"ledgerFile": ledger_file,
}

control_input := gate_input(export, closing, ledger)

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

# Override fields of the board's counts, without replacing the rest.
with_counts(closing_doc, patch) := object.union(closing_doc, {"counts": object.union(closing_doc.counts, patch)})

# Override one field of one suspense row, by row id.
with_suspense_field(export_doc, row, patch) := object.union(export_doc, {"suspense": [suspense_field_override(r, row, patch) |
	some r in export_doc.suspense
]})

suspense_field_override(r, row, patch) := replace_field(r, patch) if object.get(r, "row", null) == row

suspense_field_override(r, row, patch) := r if object.get(r, "row", null) != row

# Override one field of one quarantine row, by row id.
with_quarantine_field(export_doc, row, patch) := object.union(export_doc, {"quarantine": [quarantine_field_override(r, row, patch) |
	some r in export_doc.quarantine
]})

quarantine_field_override(r, row, patch) := replace_field(r, patch) if object.get(r, "row", null) == row

quarantine_field_override(r, row, patch) := r if object.get(r, "row", null) != row

# Override one field of one ledger entry, by entry name.
with_entry_field(ledger_doc, entry, patch) := object.union(ledger_doc, {"entries": [entry_field_override(e, entry, patch) |
	some e in ledger_doc.entries
]})

entry_field_override(e, entry, patch) := replace_field(e, patch) if object.get(e, "entry", null) == entry

entry_field_override(e, entry, patch) := e if object.get(e, "entry", null) != entry

# Drop every entry that names one name: the entry the ledger never
# recorded.
without_entry(ledger_doc, entry) := object.union(object.remove(ledger_doc, {"entries"}), {"entries": [e |
	some e in ledger_doc.entries
	e.entry != entry
]})

# Override one field of one restatement, by name.
with_restatement_field(ledger_doc, name, patch) := object.union(ledger_doc, {"restatements": [restatement_field_override(x, name, patch) |
	some x in ledger_doc.restatements
]})

restatement_field_override(x, name, patch) := replace_field(x, patch) if object.get(x, "restatement", null) == name

restatement_field_override(x, name, patch) := x if object.get(x, "restatement", null) != name
