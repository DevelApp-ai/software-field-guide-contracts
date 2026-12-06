# The suspense export validated alone — The Software Field Guide,
# issue #120.
#
# Every finding below judges ONE document: the recorded export of
# the day's unmatched rows. The deferred-matching chapter's
# disciplines are checkable facts a reviewer is supposed to verify at
# the end of every day, and the export is where most of them live:
# every early row carries its envelope (the failure class that
# classified it, the retry count and the first-seen/last-attempted
# clocks, and the TTL its class answers to), the watermark is
# honored — a row past its TTL must have left suspense, parked with
# its reason code, not still waiting — and quarantine stays separated
# from suspense: bad data is the contracts chapters' loop, early data
# is this chapter's, and a row that sits in both lists is a lie either
# way. The validator is honest about what it models: it judges the
# recorded export, never a live database connection, and the TTL it
# enforces is the TTL the envelope declares, not the platform's
# configuration.
package suspense

import rego.v1

import data.suspense.lib

# --- entrypoint ----------------------------------------------------------------

validate := {
	"valid": count([f | f := validate_findings[_]; f.severity == "error"]) == 0,
	"findings": sort([f | some f in validate_findings]),
}

validate_findings := (((((((((((f_input_invalid | f_today_invalid) | f_export_missing) | f_export_stamps) | f_suspense_shape) | f_quarantine_shape) | f_row_names) | f_envelope) | f_ttl_expired) | f_row_duplicate) | f_quarantine_inside) | f_quarantine_fields)

# --- findings: the input and the clock ------------------------------------------

f_input_invalid contains finding if {
	not is_object(input)
	finding := {
		"severity": "error",
		"rule": "input/invalid",
		"message": "input must be an object with the suspense export as input.export",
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

# --- findings: the export document and its house stamps ----------------------------

f_export_missing contains finding if {
	not is_object(export_doc)
	finding := {
		"severity": "error",
		"rule": "export/missing",
		"message": "the suspense export is required: pass it as input.export — recorded exports only, never a live database connection",
		"path": "$.export",
	}
}

f_export_stamps contains finding if {
	is_object(export_doc)
	not is_positive_integer(object.get(export_doc, "version", null))
	finding := {
		"severity": "error",
		"rule": "export/version-required",
		"message": sprintf("the export must carry a version (a positive integer): an export nobody can pin is a snapshot with delusions (%s)", [export_file]),
		"path": "$.export.version",
	}
}

f_export_stamps contains finding if {
	is_object(export_doc)
	not lib.is_nonempty_string(export_dataset)
	finding := {
		"severity": "error",
		"rule": "export/dataset-required",
		"message": sprintf("the export must name the dataset it speaks for: the dataset is the join key the closing record is judged against (%s)", [export_file]),
		"path": "$.export.dataset",
	}
}

f_export_stamps contains finding if {
	is_object(export_doc)
	not lib.is_valid_date(export_date)
	finding := {
		"severity": "error",
		"rule": "export/export-date-invalid",
		"message": sprintf("the export must carry the day it speaks for as a real YYYY-MM-DD date (exportDate) (%s)", [export_file]),
		"path": "$.export.exportDate",
	}
}

f_export_stamps contains finding if {
	is_object(export_doc)
	not lib.is_valid_date(exported_on)
	finding := {
		"severity": "error",
		"rule": "export/exported-on-invalid",
		"message": sprintf("the export must carry the day it was cut as a real YYYY-MM-DD date (exportedOn) (%s)", [export_file]),
		"path": "$.export.exportedOn",
	}
}

f_export_stamps contains finding if {
	is_object(export_doc)
	lib.is_valid_date(export_date)
	lib.is_valid_date(exported_on)
	lib.date_to_days(exported_on) < lib.date_to_days(export_date)
	finding := {
		"severity": "error",
		"rule": "export/exported-before-date",
		"message": sprintf("the export was cut before the day it speaks for: an export dated before its own exportDate is evidence from a day that had not happened (%s)", [export_file]),
		"path": "$.export.exportedOn",
	}
}

f_export_stamps contains finding if {
	is_object(export_doc)
	lib.is_valid_date(exported_on)
	lib.is_valid_date(today_date)
	lib.date_to_days(exported_on) > lib.date_to_days(today_date)
	finding := {
		"severity": "error",
		"rule": "export/exported-in-future",
		"message": sprintf("the export carries an exportedOn date in the future: evidence dated after today is evidence that has not happened (%s)", [export_file]),
		"path": "$.export.exportedOn",
	}
}

# --- findings: the two lists, as shapes ----------------------------------------------

f_suspense_shape contains finding if {
	is_object(export_doc)
	not is_array(object.get(export_doc, "suspense", null))
	finding := {
		"severity": "error",
		"rule": "suspense/must-be-array",
		"message": sprintf("the export's suspense list must be an array of envelope rows (%s)", [export_file]),
		"path": "$.export.suspense",
	}
}

f_suspense_shape contains finding if {
	is_object(export_doc)
	is_array(object.get(export_doc, "suspense", null))
	some r in object.get(export_doc, "suspense", [])
	not is_object(r)
	finding := {
		"severity": "error",
		"rule": "suspense/row-must-be-object",
		"message": sprintf("every suspense row must be an object: the envelope is the row's only decoration (%s)", [export_file]),
		"path": "$.export.suspense",
	}
}

f_quarantine_shape contains finding if {
	is_object(export_doc)
	not is_array(object.get(export_doc, "quarantine", null))
	finding := {
		"severity": "error",
		"rule": "quarantine/must-be-array",
		"message": sprintf("the export's quarantine list must be an array of parked rows — an empty list is a clean day, a missing list is a question (%s)", [export_file]),
		"path": "$.export.quarantine",
	}
}

f_quarantine_shape contains finding if {
	is_object(export_doc)
	is_array(object.get(export_doc, "quarantine", null))
	some r in object.get(export_doc, "quarantine", [])
	not is_object(r)
	finding := {
		"severity": "error",
		"rule": "quarantine/row-must-be-object",
		"message": sprintf("every quarantine row must be an object (%s)", [export_file]),
		"path": "$.export.quarantine",
	}
}

# --- findings: the row identities -----------------------------------------------------

f_row_names contains finding if {
	some r in suspense_rows
	not lib.is_nonempty_string(row_name(r))
	finding := {
		"severity": "error",
		"rule": "row/required",
		"message": sprintf("every suspense row must name the row it holds: an unnamed row cannot be resolved, swept, or accounted (%s)", [export_file]),
		"path": "$.export.suspense",
	}
}

f_row_names contains finding if {
	some r in quarantine_rows
	not lib.is_nonempty_string(row_name(r))
	finding := {
		"severity": "error",
		"rule": "row/required",
		"message": sprintf("every quarantine row must name the row it parks: an unnamed row is unauditable on its way out (%s)", [export_file]),
		"path": "$.export.quarantine",
	}
}

# --- findings: the envelope -------------------------------------------------------------

# The chapter's rule: the unmatched row is stored verbatim with the
# envelope as its only decoration — failure class, retry count,
# first-seen, last-attempted — and the payload is never transformed
# before storage. The validator checks the decoration is all there
# and internally honest; the payload is the warehouse's business.
f_envelope contains finding if {
	some r in suspense_rows
	not lib.is_nonempty_string(failure_class(r))
	finding := {
		"severity": "error",
		"rule": "envelope/failure-class-required",
		"message": sprintf("the row '%v' carries no failure class: a suspension without its envelope's first fact is a row nobody can route, re-attempt, or age (%s)", [row_name(r), export_file]),
		"path": "$.export.suspense",
	}
}

f_envelope contains finding if {
	some r in suspense_rows
	not is_count(retry_count(r))
	finding := {
		"severity": "error",
		"rule": "envelope/retry-count-invalid",
		"message": sprintf("the row '%v' carries a retry count that is not a whole number of attempts: the sweeper's pacing is a fact, not folklore (%s)", [row_name(r), export_file]),
		"path": "$.export.suspense",
	}
}

f_envelope contains finding if {
	some r in suspense_rows
	not lib.is_valid_date(first_seen(r))
	finding := {
		"severity": "error",
		"rule": "envelope/first-seen-invalid",
		"message": sprintf("the row '%v' carries no real first-seen date: a row whose age cannot be computed can never breach its watermark (%s)", [row_name(r), export_file]),
		"path": "$.export.suspense",
	}
}

f_envelope contains finding if {
	some r in suspense_rows
	not lib.is_valid_date(last_attempted(r))
	finding := {
		"severity": "error",
		"rule": "envelope/last-attempted-invalid",
		"message": sprintf("the row '%v' carries no real last-attempted date: retry evidence without its clock is a claim, not a fact (%s)", [row_name(r), export_file]),
		"path": "$.export.suspense",
	}
}

f_envelope contains finding if {
	some r in suspense_rows
	lib.is_valid_date(first_seen(r))
	lib.is_valid_date(last_attempted(r))
	lib.date_to_days(last_attempted(r)) < lib.date_to_days(first_seen(r))
	finding := {
		"severity": "error",
		"rule": "envelope/clocks-inverted",
		"message": sprintf("the row '%v' was last attempted before it was first seen: an envelope whose clocks run backwards is evidence nobody re-read (%s)", [row_name(r), export_file]),
		"path": "$.export.suspense",
	}
}

f_envelope contains finding if {
	some r in suspense_rows
	lib.is_valid_date(last_attempted(r))
	lib.is_valid_date(today_date)
	lib.date_to_days(last_attempted(r)) > lib.date_to_days(today_date)
	finding := {
		"severity": "error",
		"rule": "envelope/last-attempted-in-future",
		"message": sprintf("the row '%v' was last attempted after today: a sweep that has not happened is not evidence of a re-try (%s)", [row_name(r), export_file]),
		"path": "$.export.suspense",
	}
}

f_envelope contains finding if {
	some r in suspense_rows
	not is_positive_integer(ttl_days(r))
	finding := {
		"severity": "error",
		"rule": "envelope/ttl-invalid",
		"message": sprintf("the row '%v' carries no whole-number TTL in days: every class gets a watermark, decided with the business — a class without one is an unbounded queue (%s)", [row_name(r), export_file]),
		"path": "$.export.suspense",
	}
}

# --- findings: the watermark -------------------------------------------------------------

# The chapter's rule: an orphan older than the watermark exits
# suspense, with its reason code, parked for retention, alerting on
# its way out — expiry is a claim about upstream, not data-hygiene
# noise. A row still sitting in the suspense list past its TTL is the
# drift the issue names: the watermark said stop waiting, and nobody
# stopped.
f_ttl_expired contains finding if {
	some r in suspense_rows
	row_expired(r)
	finding := {
		"severity": "error",
		"rule": "ttl/expired-still-suspended",
		"message": sprintf("the row '%v' has been in suspense %v days against its %v-day TTL and is still waiting: the watermark passed, the row must leave with its reason code, not keep queueing (%s)", [row_name(r), days_suspended(r), ttl_days(r), export_file]),
		"path": "$.export.suspense",
	}
}

# --- findings: one row, one list -----------------------------------------------------------

f_row_duplicate contains finding if {
	some r in suspense_rows
	lib.is_nonempty_string(row_name(r))
	count([x | some x in suspense_rows; row_name(x) == row_name(r)]) > 1
	finding := {
		"severity": "error",
		"rule": "row/duplicate",
		"message": sprintf("the export carries more than one suspense row named '%v': a row is in exactly one state at a time — one row, one envelope (%s)", [row_name(r), export_file]),
		"path": "$.export.suspense",
	}
}

f_row_duplicate contains finding if {
	some r in quarantine_rows
	lib.is_nonempty_string(row_name(r))
	count([x | some x in quarantine_rows; row_name(x) == row_name(r)]) > 1
	finding := {
		"severity": "error",
		"rule": "row/duplicate",
		"message": sprintf("the export carries more than one quarantine row named '%v': one row, one exit (%s)", [row_name(r), export_file]),
		"path": "$.export.quarantine",
	}
}

# --- findings: quarantine inside suspense ------------------------------------------------------

# The boundary this chapter keeps sharp: quarantine is for bad data
# (the contracts chapters' loop, entered with prejudice), suspense is
# for early data (this chapter's loop, entered with patience). A row
# id in both lists is a routing lie: the same row cannot be poison
# and early at once.
f_quarantine_inside contains finding if {
	some r in quarantine_rows
	lib.is_nonempty_string(row_name(r))
	suspense_row_name(row_name(r))
	finding := {
		"severity": "error",
		"rule": "suspense/quarantine-inside",
		"message": sprintf("the row '%v' sits in both the suspense and the quarantine lists: quarantine is for bad data, suspense is for early data — a row in both is a routing lie (%s)", [row_name(r), export_file]),
		"path": "$.export.quarantine",
	}
}

# --- findings: the quarantine rows' own fields ---------------------------------------------------

f_quarantine_fields contains finding if {
	some r in quarantine_rows
	not lib.is_nonempty_string(failure_class(r))
	finding := {
		"severity": "error",
		"rule": "quarantine/failure-class-required",
		"message": sprintf("every quarantine row must name the failure class that prejudged it: quarantine without a class is a dumpster (%s)", [export_file]),
		"path": "$.export.quarantine",
	}
}

f_quarantine_fields contains finding if {
	some r in quarantine_rows
	not lib.is_valid_date(object.get(r, "quarantinedOn", null))
	finding := {
		"severity": "error",
		"rule": "quarantine/quarantined-on-invalid",
		"message": sprintf("every quarantine row must carry the day it was quarantined as a real YYYY-MM-DD date: entered with prejudice, dated like everything else (%s)", [export_file]),
		"path": "$.export.quarantine",
	}
}
