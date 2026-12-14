package checks.secret_rotation_records

import rego.v1

secret := {"name": "example", "region": "example-region", "rotation_enabled": true, "current_version_id": "example-version",
	"current_version_created_at": "2026-01-01T06:00:00Z"}
record := {"name": secret.name, "region": secret.region, "id": "example-record"}
external := object.union(record, {"method": "external", "version_id": "example-version", "reference": "example-ticket",
	"rotated_at": "2026-01-01T00:00:00Z", "next_due": "2026-01-03T00:00:00Z"})
base := {"check": "secret-rotation-records", "secrets": [secret], "collected_at": "2026-01-02T00:00:00Z",
	"expected": {"records": []}}

evaluate(observed, records) := ids if {
	evidence := object.union(base, {"secrets": [observed], "expected": {"records": records}})
	messages := deny with input as evidence
	ids := {regex.find_all_string_submatch_n(`\[rule: (.*)\]$`, message, 1)[0][1] | some message in messages}
}

without_schedule := object.union(secret, {"rotation_enabled": false})

test_unregistered_secret_needs_automatic_rotation if {
	evaluate(secret, []) == set()
	evaluate(without_schedule, []) == {"rotation.unregistered"}
	rules := [object.union(record, {"method": "exception"})]
	evaluate(without_schedule, rules) == set()
}

test_reader_selected_exception_still_requires_matching_region if {
	exception := object.union(record, {"method": "exception"})
	evaluate(without_schedule, [object.union(exception, {"region": "other-region"})]) == {"rotation.unregistered"}
	evaluate(without_schedule, [object.union(exception, {"region": null})]) == set()
}

test_declared_schedule_must_be_enabled if {
	schedule := object.union(record, {"method": "aws-schedule"})
	evaluate(without_schedule, [schedule]) == {"rotation.schedule-expected"}
	evaluate(secret, [schedule]) == set()
}

test_external_record_deadline if {
	overdue := object.union(external, {"next_due": "2026-01-01T01:00:00Z"})
	evaluate(without_schedule, [overdue]) == {"rotation.external-overdue"}
	evaluate(without_schedule, [external]) == set()
}

test_external_version_must_match_current if {
	different := object.union(without_schedule, {"current_version_id": "different-version"})
	evaluate(different, [external]) == {"rotation.external-version-mismatch"}
	evaluate(without_schedule, [external]) == set()
}

test_external_record_time_must_match_the_current_version if {
	evaluate(without_schedule, [external]) == set()
	later := object.union(without_schedule, {"current_version_created_at": "2026-01-02T00:00:01Z"})
	evaluate(later, [external]) == {"rotation.external-date-mismatch"}
	earlier := object.union(external, {"rotated_at": "2025-12-30T23:59:59Z"})
	evaluate(without_schedule, [earlier]) == {"rotation.external-date-mismatch"}
}

test_external_messages_cite_the_reference if {
	different := object.union(without_schedule, {"current_version_id": "different-version"})
	some message in deny with input as object.union(base, {"secrets": [different], "expected": {"records": [external]}})
	contains(message, "(example-ticket)")
}
