# The shared model for the reconciliation and suspense ledger
# conformance validator — The Software Field Guide, issue #120.
#
# Three recorded documents enter, and none of them is a live
# connection: the SUSPENSE EXPORT (the day's unmatched rows as data —
# the early rows held in suspense, each with its envelope: the
# failure class that classified it, the retry count and
# first-seen/last-attempted clocks, and the TTL of its class; the bad
# rows already routed to quarantine, parked on their way out), the
# DAILY CLOSING RECORD (the reconciliation board's own numbers: the
# rows received and the four outcomes they must account for — matched,
# suspended, quarantined, expired), and the RESOLUTION LEDGER (the
# currency restatements spend: each entry records a suspended row that
# resolved, and the scope facts — which keys, which window, which
# marts — that make a restatement's blast radius computable). The
# validator models a stated subset honestly: it judges the recorded
# exports, not the pipeline — it cannot know the warehouse's rows
# better than the export the pipeline recorded, and the restatement
# scope it checks is the scope the ledger states, not the rerun the
# platform actually executed. Every accessor here guards its input
# before touching object fields — a malformed document must produce
# findings, never a WASM trap.
package suspense

import rego.v1

import data.suspense.lib

# --- the input documents ------------------------------------------------------

export_doc := v if {
	is_object(input)
	v := object.get(input, "export", null)
}

export_doc := null if not is_object(input)

closing_doc := v if {
	is_object(input)
	v := object.get(input, "closing", null)
}

closing_doc := null if not is_object(input)

ledger_doc := v if {
	is_object(input)
	v := object.get(input, "ledger", null)
}

ledger_doc := null if not is_object(input)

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
export_file := v if {
	is_object(input)
	v := object.get(input, "exportFile", "the suspense export")
}

export_file := "the suspense export" if not is_object(input)

closing_file := v if {
	is_object(input)
	v := object.get(input, "closingFile", "the daily closing record")
}

closing_file := "the daily closing record" if not is_object(input)

ledger_file := v if {
	is_object(input)
	v := object.get(input, "ledgerFile", "the resolution ledger")
}

ledger_file := "the resolution ledger" if not is_object(input)

# --- arrays, defensively -------------------------------------------------------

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

# A positive integer — versions are whole numbers, and a TTL of zero
# days is no watermark at all.
is_positive_integer(v) if {
	is_number(v)
	v == floor(v)
	v > 0
}

# A whole number of rows — the board's counts may be zero (a day can
# close with nothing quarantined), but never fractional, negative, or
# a string.
is_count(v) if {
	is_number(v)
	v == floor(v)
	v >= 0
}

# --- the export: its house stamps ----------------------------------------------

export_dataset := object.get(export_doc, "dataset", null)

export_date := object.get(export_doc, "exportDate", null)

exported_on := object.get(export_doc, "exportedOn", null)

# --- the export: the two lists -------------------------------------------------

# The early rows, each with its envelope; the bad rows, parked on
# their way out. Non-object rows are skipped here — shape findings
# name them, accessor rows never touch their fields.
suspense_rows := [r |
	some r in as_array(export_doc, "suspense")
	is_object(r)
]

quarantine_rows := [r |
	some r in as_array(export_doc, "quarantine")
	is_object(r)
]

# --- the export: the envelope ---------------------------------------------------

row_name(r) := object.get(r, "row", null)

failure_class(r) := object.get(r, "failureClass", null)

retry_count(r) := object.get(r, "retryCount", null)

first_seen(r) := object.get(r, "firstSeen", null)

last_attempted(r) := object.get(r, "lastAttempted", null)

ttl_days(r) := object.get(r, "ttlDays", null)

# The watermark arithmetic, guarded: a row's age in days is only
# computed from a real first-seen date against a real today, so a
# malformed envelope can never trap the calendar.
days_suspended(r) := days if {
	lib.is_valid_date(first_seen(r))
	lib.is_valid_date(today_date)
	days := lib.date_to_days(today_date) - lib.date_to_days(first_seen(r))
}

# A row is past its class's watermark when its age exceeds the TTL
# its envelope declares — the point past which the platform stops
# waiting and the row must have left suspense, parked with its reason
# code. Still sitting in the suspense list past that point is the
# drift the issue names.
row_expired(r) if {
	days_suspended(r) > ttl_days(r)
}

# The names the quarantine-inside join is built on: a row id that
# appears in the suspense list.
suspense_row_name(name) if {
	some r in suspense_rows
	row_name(r) == name
}

# A row id that appears in the quarantine list.
quarantine_row_name(name) if {
	some r in quarantine_rows
	row_name(r) == name
}

# --- the closing record: the board's own numbers ----------------------------------

counts_doc := v if {
	is_object(closing_doc)
	v := object.get(closing_doc, "counts", null)
	is_object(v)
}

counts_doc := null if {
	is_object(closing_doc)
	not is_object(object.get(closing_doc, "counts", null))
}

counts_doc := null if not is_object(closing_doc)

count_value(key) := object.get(counts_doc, key, null)

# The five numbers the reconciliation identity is built from. All
# five must be readable before the identity is asked — a board with a
# missing number is a question, not a proof.
counts_readable if {
	is_count(count_value("rowsIn"))
	is_count(count_value("matched"))
	is_count(count_value("suspended"))
	is_count(count_value("quarantined"))
	is_count(count_value("expired"))
}

# The identity itself: rows received = matched + suspended +
# quarantined + expired. The day it does not close is the day
# something is lost, and that day is an incident, not a Tuesday.
outcomes_total := t if {
	counts_readable
	t := ((count_value("matched") + count_value("suspended")) + count_value("quarantined")) + count_value("expired")
}

board_closes if {
	counts_readable
	count_value("rowsIn") == outcomes_total
}

identity_gap := g if {
	counts_readable
	g := count_value("rowsIn") - outcomes_total
}

# --- the resolution ledger -------------------------------------------------------

entry_rows := [e |
	some e in as_array(ledger_doc, "entries")
	is_object(e)
]

restatement_rows := [x |
	some x in as_array(ledger_doc, "restatements")
	is_object(x)
]

entry_name(e) := object.get(e, "entry", null)

entry_row(e) := object.get(e, "row", null)

entry_resolved_on(e) := object.get(e, "resolvedOn", null)

# The scope facts — which keys, which window, which marts the
# incomplete state fed downstream. This is what a restatement spends:
# from the entry, the platform can compute what was built from the
# incomplete state, so the correction is scoped instead of a blanket
# rerun behind which nobody can state what actually changed.
entry_scope(e) := v if {
	is_object(object.get(e, "scope", null))
	v := object.get(e, "scope", null)
}

entry_scope(e) := null if not is_object(object.get(e, "scope", null))

scope_keys(e) := as_array(entry_scope(e), "keys")

scope_window(e) := object.get(entry_scope(e), "window", null)

scope_marts(e) := as_array(entry_scope(e), "marts")

scope_complete(e) if {
	entry_scope(e) != null
	count([k | some k in scope_keys(e); lib.is_nonempty_string(k)]) > 0
	lib.is_valid_date(scope_window(e))
	count([m | some m in scope_marts(e); lib.is_nonempty_string(m)]) > 0
}

# The joins the gate is built on: an entry is recorded when the
# ledger carries its name, and a restatement is scoped when it cites
# at least one recorded entry.
entry_recorded(name) if {
	some e in entry_rows
	entry_name(e) == name
}

restatement_name(x) := object.get(x, "restatement", null)

restatement_entries(x) := as_array(x, "entries")

restated_on(x) := object.get(x, "restatedOn", null)

cites_recorded_entry(x) if {
	some n in restatement_entries(x)
	entry_recorded(n)
}
