# Reconciliation and suspense ledger conformance gate — The Software
# Field Guide, issue #120.
#
# The export validated alone proves the envelopes; the gate is where
# the day's accounting must close. Three recorded documents meet
# here: the daily closing record (the board's own numbers — the rows
# received and the four outcomes they must account for), the suspense
# export (the unmatched rows those numbers claim, as data), and the
# resolution ledger (the entries whose scope facts make a
# restatement's blast radius computable). The drifts the gate knows
# by name: a reconciliation identity that does not close, with the
# unaccounted difference named — unaccounted data is an incident,
# not a Tuesday; a closing record whose suspended or quarantined
# counts the export does not carry — a row that never appears in the
# identity is exactly what quietly rots; a restatement with no
# resolution-ledger scope — a blanket rerun behind which nobody can
# state what changed; a restatement citing an entry the ledger never
# recorded; and a resolution-ledger entry that enabled nothing — no
# keys, no window, no marts — because restatement scope is computed
# from the entry, and an entry that cannot scope anything is a
# currency nobody can spend. What also fails the gate is a document
# the gate cannot read — a closing record or ledger with broken
# stamps or shapes is a question the gate refuses to answer on its
# own inputs. The verdict ladder separates the failures honestly:
# unreadable (a document is malformed), drifts (only join drifts),
# consistent. The cards render the whole board: the day's five
# numbers, one card each, verdict by the join. A deliberately
# uncited ledger entry is evidence on file, not a drift — like the
# identity catalog's reserved secret, availability is not a failure.
#
# Input (JSON): {"export": {...}, "closing": {...}, "ledger": {...},
#                "today": "YYYY-MM-DD", "exportFile": "...",
#                "closingFile": "...", "ledgerFile": "..."}
# Result:       {"valid": bool, "findings": [...], "cards": [...], "verdict": "..."}
package suspense

import rego.v1

import data.suspense.lib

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

gate_findings := (((((((((((((((validate_findings) | g_closing_missing) | g_closing_stamps) | g_closing_shape) | g_ledger_missing) | g_ledger_stamps) | g_ledger_shape) | g_dataset_mismatch) | g_date_mismatch) | g_ledger_dataset_mismatch) | g_identity_breach) | g_suspended_mismatch) | g_quarantined_mismatch) | g_restatement_scope) | g_restatement_unknown) | g_entry_scope

# --- findings: the closing record at the gate ---------------------------------

g_closing_missing contains finding if {
	not is_object(closing_doc)
	finding := {
		"severity": "error",
		"rule": "closing/missing",
		"message": "the daily closing record is required at the gate: pass it as input.closing — the reconciliation identity is the gate's own question",
		"path": "$.closing",
	}
}

g_closing_stamps contains finding if {
	is_object(closing_doc)
	not is_positive_integer(object.get(closing_doc, "version", null))
	finding := {
		"severity": "error",
		"rule": "closing/version-required",
		"message": sprintf("the closing record must carry a version (a positive integer): a board nobody can pin is a report, not a record (%s)", [closing_file]),
		"path": "$.closing.version",
	}
}

g_closing_stamps contains finding if {
	is_object(closing_doc)
	not lib.is_nonempty_string(object.get(closing_doc, "dataset", null))
	finding := {
		"severity": "error",
		"rule": "closing/dataset-required",
		"message": sprintf("the closing record must name the dataset it closes: the dataset is the join key the export is judged against (%s)", [closing_file]),
		"path": "$.closing.dataset",
	}
}

g_closing_stamps contains finding if {
	is_object(closing_doc)
	not lib.is_valid_date(object.get(closing_doc, "date", null))
	finding := {
		"severity": "error",
		"rule": "closing/date-invalid",
		"message": sprintf("the closing record must carry the day it closes as a real YYYY-MM-DD date: reconciliation runs per day, per source (%s)", [closing_file]),
		"path": "$.closing.date",
	}
}

g_closing_stamps contains finding if {
	is_object(closing_doc)
	not lib.is_nonempty_string(object.get(closing_doc, "owner", null))
	finding := {
		"severity": "error",
		"rule": "closing/owner-required",
		"message": sprintf("the closing record must name an owner: the day the identity does not close is an incident, and an incident needs somebody to page (%s)", [closing_file]),
		"path": "$.closing.owner",
	}
}

# --- findings: the board's own numbers --------------------------------------------

g_closing_shape contains finding if {
	is_object(closing_doc)
	not is_object(object.get(closing_doc, "counts", null))
	finding := {
		"severity": "error",
		"rule": "closing/counts-must-be-object",
		"message": sprintf("the closing record's counts must be an object: {rowsIn, matched, suspended, quarantined, expired} — the five numbers the identity is built from (%s)", [closing_file]),
		"path": "$.closing.counts",
	}
}

g_closing_shape contains finding if {
	counts_doc != null
	not is_count(count_value("rowsIn"))
	finding := {
		"severity": "error",
		"rule": "counts/rows-in-required",
		"message": sprintf("the board must carry rowsIn as a whole number of rows received — the identity's left side (%s)", [closing_file]),
		"path": "$.closing.counts.rowsIn",
	}
}

g_closing_shape contains finding if {
	counts_doc != null
	not is_count(count_value("matched"))
	finding := {
		"severity": "error",
		"rule": "counts/matched-required",
		"message": sprintf("the board must carry matched as a whole number of rows landed on the day (%s)", [closing_file]),
		"path": "$.closing.counts.matched",
	}
}

g_closing_shape contains finding if {
	counts_doc != null
	not is_count(count_value("suspended"))
	finding := {
		"severity": "error",
		"rule": "counts/suspended-required",
		"message": sprintf("the board must carry suspended as a whole number of rows held in suspense — the number the export's suspense list must account for (%s)", [closing_file]),
		"path": "$.closing.counts.suspended",
	}
}

g_closing_shape contains finding if {
	counts_doc != null
	not is_count(count_value("quarantined"))
	finding := {
		"severity": "error",
		"rule": "counts/quarantined-required",
		"message": sprintf("the board must carry quarantined as a whole number of rows routed out as bad data (%s)", [closing_file]),
		"path": "$.closing.counts.quarantined",
	}
}

g_closing_shape contains finding if {
	counts_doc != null
	not is_count(count_value("expired"))
	finding := {
		"severity": "error",
		"rule": "counts/expired-required",
		"message": sprintf("the board must carry expired as a whole number of rows past their watermark, parked with reason codes (%s)", [closing_file]),
		"path": "$.closing.counts.expired",
	}
}

# --- findings: the resolution ledger at the gate -----------------------------------

g_ledger_missing contains finding if {
	not is_object(ledger_doc)
	finding := {
		"severity": "error",
		"rule": "ledger/missing",
		"message": "the resolution ledger is required at the gate: pass it as input.ledger — restatement scope is computed from the ledger, never asserted by the restatement",
		"path": "$.ledger",
	}
}

g_ledger_stamps contains finding if {
	is_object(ledger_doc)
	not is_positive_integer(object.get(ledger_doc, "version", null))
	finding := {
		"severity": "error",
		"rule": "ledger/version-required",
		"message": sprintf("the resolution ledger must carry a version (a positive integer): the currency restatements spend is versioned like everything else (%s)", [ledger_file]),
		"path": "$.ledger.version",
	}
}

g_ledger_stamps contains finding if {
	is_object(ledger_doc)
	not lib.is_nonempty_string(object.get(ledger_doc, "dataset", null))
	finding := {
		"severity": "error",
		"rule": "ledger/dataset-required",
		"message": sprintf("the resolution ledger must name the dataset its entries resolve for: scope is a fact about one dataset's aggregates (%s)", [ledger_file]),
		"path": "$.ledger.dataset",
	}
}

g_ledger_shape contains finding if {
	is_object(ledger_doc)
	not is_array(object.get(ledger_doc, "entries", null))
	finding := {
		"severity": "error",
		"rule": "ledger/entries-must-be-array",
		"message": sprintf("the ledger's entries must be an array of resolution rows — an empty ledger is a quiet day, a missing one is a question (%s)", [ledger_file]),
		"path": "$.ledger.entries",
	}
}

g_ledger_shape contains finding if {
	is_object(ledger_doc)
	is_array(object.get(ledger_doc, "entries", null))
	some e in object.get(ledger_doc, "entries", [])
	not is_object(e)
	finding := {
		"severity": "error",
		"rule": "ledger/row-must-be-object",
		"message": sprintf("every ledger entry must be an object: {entry, row, resolvedOn, scope} (%s)", [ledger_file]),
		"path": "$.ledger.entries",
	}
}

g_ledger_shape contains finding if {
	is_object(ledger_doc)
	not is_array(object.get(ledger_doc, "restatements", null))
	finding := {
		"severity": "error",
		"rule": "ledger/restatements-must-be-array",
		"message": sprintf("the ledger's restatements must be an array: restatements are recorded where the scope they spent lives, not on a wiki (%s)", [ledger_file]),
		"path": "$.ledger.restatements",
	}
}

g_ledger_shape contains finding if {
	some e in entry_rows
	not lib.is_nonempty_string(entry_name(e))
	finding := {
		"severity": "error",
		"rule": "entry/entry-required",
		"message": sprintf("every ledger entry must name itself: a restatement cites entries by name, and an unnamed entry cannot be cited (%s)", [ledger_file]),
		"path": "$.ledger.entries",
	}
}

g_ledger_shape contains finding if {
	some e in entry_rows
	not lib.is_nonempty_string(entry_row(e))
	finding := {
		"severity": "error",
		"rule": "entry/row-required",
		"message": sprintf("every ledger entry must name the row it resolved: a resolution for no row is a currency minted from nothing (%s)", [ledger_file]),
		"path": "$.ledger.entries",
	}
}

g_ledger_shape contains finding if {
	some e in entry_rows
	not lib.is_valid_date(entry_resolved_on(e))
	finding := {
		"severity": "error",
		"rule": "entry/resolved-on-invalid",
		"message": sprintf("every ledger entry must carry the day the row resolved as a real YYYY-MM-DD date (%s)", [ledger_file]),
		"path": "$.ledger.entries",
	}
}

g_ledger_shape contains finding if {
	some e in entry_rows
	lib.is_nonempty_string(entry_name(e))
	count([x | some x in entry_rows; entry_name(x) == entry_name(e)]) > 1
	finding := {
		"severity": "error",
		"rule": "entry/entry-duplicate",
		"message": sprintf("the ledger carries more than one entry named '%v': one entry, one row, one scope (%s)", [entry_name(e), ledger_file]),
		"path": "$.ledger.entries",
	}
}

g_ledger_shape contains finding if {
	some x in restatement_rows
	not lib.is_valid_date(restated_on(x))
	finding := {
		"severity": "error",
		"rule": "restatement/restated-on-invalid",
		"message": sprintf("every restatement must carry the day it ran as a real YYYY-MM-DD date: a correction is dated like the mistake (%s)", [ledger_file]),
		"path": "$.ledger.restatements",
	}
}

# --- the joins: the documents must speak for the same day and dataset ----------------

g_dataset_mismatch contains finding if {
	is_object(closing_doc)
	is_object(export_doc)
	lib.is_nonempty_string(export_dataset)
	lib.is_nonempty_string(object.get(closing_doc, "dataset", null))
	object.get(closing_doc, "dataset", null) != export_dataset
	finding := {
		"severity": "error",
		"rule": "gate/dataset-mismatch",
		"message": sprintf("the closing record answers for the dataset '%v', which the export never names: a board and an export for different datasets cannot close each other's day (%s, %s)", [object.get(closing_doc, "dataset", null), export_file, closing_file]),
		"path": "$.closing.dataset",
	}
}

g_date_mismatch contains finding if {
	is_object(closing_doc)
	is_object(export_doc)
	lib.is_valid_date(export_date)
	lib.is_valid_date(object.get(closing_doc, "date", null))
	object.get(closing_doc, "date", null) != export_date
	finding := {
		"severity": "error",
		"rule": "gate/date-mismatch",
		"message": sprintf("the closing record closes %v, but the export speaks for %v: reconciliation runs per day — a day's numbers and a day's rows must be the same day (%s, %s)", [object.get(closing_doc, "date", null), export_date, closing_file, export_file]),
		"path": "$.closing.date",
	}
}

g_ledger_dataset_mismatch contains finding if {
	is_object(ledger_doc)
	is_object(export_doc)
	lib.is_nonempty_string(export_dataset)
	lib.is_nonempty_string(object.get(ledger_doc, "dataset", null))
	object.get(ledger_doc, "dataset", null) != export_dataset
	finding := {
		"severity": "error",
		"rule": "gate/ledger-dataset-mismatch",
		"message": sprintf("the resolution ledger speaks for the dataset '%v', which the export never names: restatement scope is a fact about one dataset's aggregates (%s, %s)", [object.get(ledger_doc, "dataset", null), ledger_file, export_file]),
		"path": "$.ledger.dataset",
	}
}

# --- the drifts, named -------------------------------------------------------------

# (1) The identity breach: rows received must equal matched +
# suspended + quarantined + expired, per day, per source, as a query
# whose result is either equal or an incident. The finding names the
# unaccounted difference — the rows that disappeared between states,
# which means a transition was written outside the state machine.
g_identity_breach contains finding if {
	counts_readable
	identity_gap > 0
	finding := {
		"severity": "error",
		"rule": "gate/identity-breach",
		"message": sprintf("the reconciliation identity does not close: rows received %v, the four outcomes account for %v — %v row(s) unaccounted: unaccounted data is an incident, not a Tuesday (%s)", [count_value("rowsIn"), outcomes_total, identity_gap, closing_file]),
		"path": "$.closing.counts",
	}
}

g_identity_breach contains finding if {
	counts_readable
	identity_gap < 0
	finding := {
		"severity": "error",
		"rule": "gate/identity-breach",
		"message": sprintf("the reconciliation identity does not close: rows received %v, but the four outcomes account for %v — %v row(s) accounted twice: a row is in exactly one state at a time (%s)", [count_value("rowsIn"), outcomes_total, 0 - identity_gap, closing_file]),
		"path": "$.closing.counts",
	}
}

# (2) The suspended mismatch: the closing record claims N rows held
# in suspense, and the export carries another number of envelopes. A
# row that never appears in the identity is exactly what quietly
# rots; a row the identity claims that no envelope backs is the same
# rot from the other side.
g_suspended_mismatch contains finding if {
	counts_readable
	is_object(export_doc)
	is_array(object.get(export_doc, "suspense", null))
	count_value("suspended") != count(suspense_rows)
	finding := {
		"severity": "error",
		"rule": "gate/suspended-mismatch",
		"message": sprintf("the closing record accounts %v suspended rows, but the export carries %v: a row that never appears in the identity is exactly what quietly rots (%s, %s)", [count_value("suspended"), count(suspense_rows), closing_file, export_file]),
		"path": "$.closing.counts.suspended",
	}
}

# (3) The quarantined mismatch: the same join for the bad-data exit —
# quarantine rows are counted, not felt.
g_quarantined_mismatch contains finding if {
	counts_readable
	is_object(export_doc)
	is_array(object.get(export_doc, "quarantine", null))
	count_value("quarantined") != count(quarantine_rows)
	finding := {
		"severity": "error",
		"rule": "gate/quarantined-mismatch",
		"message": sprintf("the closing record accounts %v quarantined rows, but the export carries %v: bad data is an incident with a count, not a rumor (%s, %s)", [count_value("quarantined"), count(quarantine_rows), closing_file, export_file]),
		"path": "$.closing.counts.quarantined",
	}
}

# (4) The unscoped restatement: a restatement of already-published
# aggregates must cite the resolution-ledger entries that make its
# scope computable — which keys, which windows, which marts. A
# restatement without its ledger scope is a blanket rerun behind
# which nobody can state what actually changed.
g_restatement_scope contains finding if {
	some x in restatement_rows
	count(restatement_entries(x)) == 0
	finding := {
		"severity": "error",
		"rule": "gate/restatement-unscoped",
		"message": sprintf("the restatement '%v' cites no resolution-ledger entries: restatement rides on the ledger — scoped by it, or it is a blanket rerun behind which nobody can state what changed (%s)", [restatement_name(x), ledger_file]),
		"path": "$.ledger.restatements",
	}
}

# (5) The unknown entry: a restatement citing an entry the ledger
# never recorded spends currency the ledger never minted.
g_restatement_unknown contains finding if {
	some x in restatement_rows
	some n in restatement_entries(x)
	not entry_recorded(n)
	finding := {
		"severity": "error",
		"rule": "gate/restatement-entry-unknown",
		"message": sprintf("the restatement '%v' cites the entry '%v', which the ledger never recorded: scope is computed from recorded entries, never asserted by the restatement (%s)", [restatement_name(x), n, ledger_file]),
		"path": "$.ledger.restatements",
	}
}

# (6) The entry that enabled nothing: the ledger entry's whole job is
# to make the restatement's blast radius computable — which keys,
# which time windows, which marts the incomplete state fed. An entry
# without its scope facts cannot scope any restatement, so it
# enabled nothing: a currency nobody can spend.
g_entry_scope contains finding if {
	some e in entry_rows
	not scope_complete(e)
	finding := {
		"severity": "error",
		"rule": "gate/entry-scope-required",
		"message": sprintf("the resolution-ledger entry '%v' carries no complete scope (keys, window, marts): restatement scope is computed from the entry, and an entry that cannot scope anything enabled nothing (%s)", [entry_name(e), ledger_file]),
		"path": "$.ledger.entries",
	}
}

# --- the cards: the reconciliation board ---------------------------------------------

# The board: the day's five numbers, one card each, verdict by the
# join — the identity's closure colors every card, the count joins
# color their own. Only a readable board renders; malformed counts
# are findings, not cards.
advice_cards := [rows_in_card, matched_card, suspended_card, quarantined_card, expired_card] if counts_readable

advice_cards := [] if not counts_readable

rows_in_card := {
	"area": "board",
	"item": "rows in",
	"verdict": "drifts",
	"detail": sprintf("closing says %v rows received; the four outcomes account for %v (%s)", [count_value("rowsIn"), outcomes_total, closing_file]),
} if not board_closes

rows_in_card := {
	"area": "board",
	"item": "rows in",
	"verdict": "consistent",
	"detail": sprintf("closing says %v rows received; the four outcomes account for %v (%s)", [count_value("rowsIn"), outcomes_total, closing_file]),
} if board_closes

matched_card := {
	"area": "board",
	"item": "matched",
	"verdict": "drifts",
	"detail": sprintf("closing says %v landed on the day (%s)", [count_value("matched"), closing_file]),
} if not board_closes

matched_card := {
	"area": "board",
	"item": "matched",
	"verdict": "consistent",
	"detail": sprintf("closing says %v landed on the day (%s)", [count_value("matched"), closing_file]),
} if board_closes

suspended_card := {
	"area": "board",
	"item": "suspended",
	"verdict": "drifts",
	"detail": sprintf("closing says %v suspended; the export carries %v envelopes (%s, %s)", [count_value("suspended"), count(suspense_rows), closing_file, export_file]),
} if not board_closes

suspended_card := {
	"area": "board",
	"item": "suspended",
	"verdict": "drifts",
	"detail": sprintf("closing says %v suspended; the export carries %v envelopes (%s, %s)", [count_value("suspended"), count(suspense_rows), closing_file, export_file]),
} if {
	board_closes
	count_value("suspended") != count(suspense_rows)
}

suspended_card := {
	"area": "board",
	"item": "suspended",
	"verdict": "consistent",
	"detail": sprintf("closing says %v suspended; the export carries %v envelopes (%s, %s)", [count_value("suspended"), count(suspense_rows), closing_file, export_file]),
} if {
	board_closes
	count_value("suspended") == count(suspense_rows)
}

quarantined_card := {
	"area": "board",
	"item": "quarantined",
	"verdict": "drifts",
	"detail": sprintf("closing says %v quarantined; the export carries %v in quarantine (%s, %s)", [count_value("quarantined"), count(quarantine_rows), closing_file, export_file]),
} if not board_closes

quarantined_card := {
	"area": "board",
	"item": "quarantined",
	"verdict": "drifts",
	"detail": sprintf("closing says %v quarantined; the export carries %v in quarantine (%s, %s)", [count_value("quarantined"), count(quarantine_rows), closing_file, export_file]),
} if {
	board_closes
	count_value("quarantined") != count(quarantine_rows)
}

quarantined_card := {
	"area": "board",
	"item": "quarantined",
	"verdict": "consistent",
	"detail": sprintf("closing says %v quarantined; the export carries %v in quarantine (%s, %s)", [count_value("quarantined"), count(quarantine_rows), closing_file, export_file]),
} if {
	board_closes
	count_value("quarantined") == count(quarantine_rows)
}

expired_card := {
	"area": "board",
	"item": "expired",
	"verdict": "drifts",
	"detail": sprintf("closing says %v past their watermark, parked with reason codes (%s)", [count_value("expired"), closing_file]),
} if not board_closes

expired_card := {
	"area": "board",
	"item": "expired",
	"verdict": "consistent",
	"detail": sprintf("closing says %v past their watermark, parked with reason codes (%s)", [count_value("expired"), closing_file]),
} if board_closes

# --- the verdict ladder ---------------------------------------------------------------

# The conformance ladder, honest about what each rung means: a
# document the gate cannot read is a question the gate refuses to
# answer; drifts are conformance failures the day must fix before its
# accounting is believed; a day whose identity closes, whose counts
# the export backs, and whose restatements spent recorded scope is
# consistent.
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
