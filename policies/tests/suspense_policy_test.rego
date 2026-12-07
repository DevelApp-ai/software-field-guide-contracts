package suspense.policy_test

import rego.v1

import data.suspense

import data.suspense.fixture

error_rules(r) := {f.rule | some f in r.findings; f.severity == "error"}

# --- the control ---------------------------------------------------------------

test_control_export_valid if {
	r := suspense.validate with input as fixture.validate_input(fixture.export)
	r.valid == true
	count(r.findings) == 0
}

test_input_must_be_object if {
	r := suspense.validate with input as [1, 2]
	not r.valid
	r.findings[0].rule == "input/invalid"
}

test_today_invalid if {
	r := suspense.validate with input as {"export": fixture.export, "today": "2026-13-01"}
	not r.valid
	error_rules(r)["input/today-invalid"]
}

# --- the export document and its house stamps ----------------------------------

test_export_missing if {
	r := suspense.validate with input as {"today": fixture.today}
	not r.valid
	error_rules(r)["export/missing"]
}

test_export_version_required if {
	e := fixture.with_field(fixture.export, {"version": null})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["export/version-required"]
}

test_export_dataset_required if {
	e := fixture.with_field(fixture.export, {"dataset": ""})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["export/dataset-required"]
}

test_export_date_invalid if {
	e := fixture.with_field(fixture.export, {"exportDate": "20/10/2026"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["export/export-date-invalid"]
}

test_exported_on_invalid if {
	e := fixture.with_field(fixture.export, {"exportedOn": "not a date"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["export/exported-on-invalid"]
}

# An export cut before the day it speaks for: evidence from a day
# that had not happened.
test_exported_before_date if {
	e := fixture.with_field(fixture.export, {"exportedOn": "2026-10-19"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["export/exported-before-date"]
}

test_exported_in_future if {
	e := fixture.with_field(fixture.export, {"exportedOn": "2026-12-01"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["export/exported-in-future"]
}

# --- the two lists, as shapes ---------------------------------------------------

test_suspense_must_be_array if {
	e := fixture.with_field(fixture.export, {"suspense": "webhook-4411"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["suspense/must-be-array"]
}

test_suspense_row_must_be_object if {
	e := fixture.with_field(fixture.export, {"suspense": array.concat(fixture.export.suspense, ["webhook-4411"])})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["suspense/row-must-be-object"]
}

test_quarantine_must_be_array if {
	e := fixture.with_field(fixture.export, {"quarantine": null})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["quarantine/must-be-array"]
}

test_quarantine_row_must_be_object if {
	e := fixture.with_field(fixture.export, {"quarantine": ["webhook-9902"]})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["quarantine/row-must-be-object"]
}

# --- the row identities -----------------------------------------------------------

test_suspense_row_required if {
	e := fixture.with_suspense_field(fixture.export, "webhook-4417", {"row": ""})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["row/required"]
}

test_quarantine_row_required if {
	e := fixture.with_quarantine_field(fixture.export, "webhook-9902", {"row": null})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["row/required"]
}

test_suspense_row_duplicate if {
	e := fixture.with_field(fixture.export, {"suspense": array.concat(fixture.export.suspense, [fixture.export.suspense[0]])})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["row/duplicate"]
}

test_quarantine_row_duplicate if {
	e := fixture.with_field(fixture.export, {"quarantine": array.concat(fixture.export.quarantine, [fixture.export.quarantine[0]])})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["row/duplicate"]
}

# --- the envelope -----------------------------------------------------------------

# The suspense row without its failure class: the issue's named
# broken variant. A row nobody can route, re-attempt, or age.
test_failure_class_required if {
	e := fixture.with_suspense_field(fixture.export, "webhook-4411", {"failureClass": ""})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["envelope/failure-class-required"]
}

test_failure_class_finding_names_the_row if {
	e := fixture.with_suspense_field(fixture.export, "webhook-4411", {"failureClass": ""})
	r := suspense.validate with input as fixture.validate_input(e)
	some f in r.findings
	f.rule == "envelope/failure-class-required"
	contains(f.message, "webhook-4411")
	contains(f.message, "export.yaml")
}

test_retry_count_invalid if {
	e := fixture.with_suspense_field(fixture.export, "webhook-4411", {"retryCount": -1})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["envelope/retry-count-invalid"]
}

test_retry_count_must_be_a_number if {
	e := fixture.with_suspense_field(fixture.export, "webhook-4411", {"retryCount": "3"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["envelope/retry-count-invalid"]
}

test_first_seen_invalid if {
	e := fixture.with_suspense_field(fixture.export, "webhook-4411", {"firstSeen": "2026-02-30"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["envelope/first-seen-invalid"]
}

test_last_attempted_invalid if {
	e := fixture.with_suspense_field(fixture.export, "webhook-4417", {"lastAttempted": ""})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["envelope/last-attempted-invalid"]
}

# An envelope whose clocks run backwards: the issue's named broken
# variant. Evidence nobody re-read.
test_clocks_inverted if {
	e := fixture.with_suspense_field(fixture.export, "webhook-4417", {"lastAttempted": "2026-10-18"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["envelope/clocks-inverted"]
}

test_last_attempted_in_future if {
	e := fixture.with_suspense_field(fixture.export, "webhook-4417", {"lastAttempted": "2026-12-01"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["envelope/last-attempted-in-future"]
}

test_ttl_invalid if {
	e := fixture.with_suspense_field(fixture.export, "webhook-4411", {"ttlDays": 0})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["envelope/ttl-invalid"]
}

# --- the watermark ----------------------------------------------------------------

# The row past its watermark still waiting: the issue's named broken
# variant. The watermark said stop waiting, and nobody stopped.
test_ttl_expired_still_suspended if {
	e := fixture.with_suspense_field(fixture.export, "scada-log-2201", {"firstSeen": "2026-09-15"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["ttl/expired-still-suspended"]
}

test_ttl_expired_finding_names_the_age_and_the_watermark if {
	e := fixture.with_suspense_field(fixture.export, "scada-log-2201", {"firstSeen": "2026-09-15"})
	r := suspense.validate with input as fixture.validate_input(e)
	some f in r.findings
	f.rule == "ttl/expired-still-suspended"
	contains(f.message, "scada-log-2201")
	contains(f.message, "35")
	contains(f.message, "21-day")
}

# The control's oldest row sits inside its watermark: 4 days
# suspended against a 21-day TTL, and no expiry fires.
test_ttl_not_expired_inside_the_watermark if {
	r := suspense.validate with input as fixture.validate_input(fixture.export)
	count([f | some f in r.findings; f.rule == "ttl/expired-still-suspended"]) == 0
}

# --- quarantine inside suspense ------------------------------------------------------

# A row id in both lists: the issue's named broken variant. Poison
# and early at once — a routing lie either way.
test_quarantine_inside if {
	e := fixture.with_quarantine_field(fixture.export, "webhook-9902", {"row": "webhook-4411"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["suspense/quarantine-inside"]
}

test_quarantine_inside_finding_names_the_row if {
	e := fixture.with_quarantine_field(fixture.export, "webhook-9902", {"row": "webhook-4411"})
	r := suspense.validate with input as fixture.validate_input(e)
	some f in r.findings
	f.rule == "suspense/quarantine-inside"
	contains(f.message, "webhook-4411")
}

# --- the quarantine rows' own fields ---------------------------------------------------

test_quarantine_failure_class_required if {
	e := fixture.with_quarantine_field(fixture.export, "webhook-9902", {"failureClass": ""})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["quarantine/failure-class-required"]
}

test_quarantined_on_invalid if {
	e := fixture.with_quarantine_field(fixture.export, "webhook-9902", {"quarantinedOn": "yesterday"})
	r := suspense.validate with input as fixture.validate_input(e)
	not r.valid
	error_rules(r)["quarantine/quarantined-on-invalid"]
}

# --- lib parity: the date helpers are a verbatim copy of the estate lib --------------

test_epoch_is_day_zero if {
	suspense.lib.date_to_days("1970-01-01") == 0
}

test_consecutive_days if {
	suspense.lib.date_to_days("2026-10-20") - suspense.lib.date_to_days("2026-10-19") == 1
}

test_impossible_date_rejected if {
	not suspense.lib.is_valid_date("2026-02-30")
}
