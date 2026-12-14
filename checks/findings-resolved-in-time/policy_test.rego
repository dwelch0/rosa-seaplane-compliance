package checks.findings_resolved_in_time

import rego.v1

finding := {
	"check": "example-source",
	"target": "example-account",
	"rule": "example.resource",
	"kind": "violation",
	"resource_key": "example-resource",
	"event_day": null,
	"first_seen": "2026-01-01T04:00:00Z",
	"last_seen": "2026-01-02T03:00:00Z",
	"closed_at": null,
}
base := {
	"check": "findings-resolved-in-time",
	"collected_at": "2026-01-09T03:00:00Z",
	"expected": {"deadline_days": {"violation": 7, "incomplete": 3}, "missed_run_days": 3},
	"findings": [finding],
	"missing": [],
}

test_open_violation_past_deadline if {
	deny == {"example-source / example-account / example.resource (example-resource) has been open more than 7 days since 2026-01-01T04:00:00Z (last observed 2026-01-02T03:00:00Z) [rule: findings.overdue]"} with input as base
	count(deny) == 0 with input as base with input.collected_at as "2026-01-08T04:00:00Z"
}

test_event_incomplete_uses_its_own_deadline_and_retains_day if {
	row := object.union(finding, {"kind": "incomplete", "first_seen": "2026-01-06T02:00:00Z",
		"last_seen": "2026-01-08T02:00:00Z", "event_day": "2026-01-05", "resource_key": null})
	deny == {"example-source / example-account / example.resource (all observations for this rule, event day 2026-01-05) has been open more than 3 days since 2026-01-06T02:00:00Z (last observed 2026-01-08T02:00:00Z) [rule: findings.overdue]"} with input as base with input.findings as [row]
	count(deny) == 0 with input as base with input.findings as [row] with input.collected_at as "2026-01-09T02:00:00Z"
}

test_closed_finding_is_preserved_in_evidence_without_an_open_denial if {
	row := object.union(finding, {"closed_at": "2026-01-09T02:00:00Z"})
	count(deny) == 0 with input as base with input.findings as [row]
}

test_gap_strictly_greater_than_threshold if {
	gap := {"first_day": "2026-01-05", "last_day": "2026-01-08", "days": 4}
	deny == {"4 days without a complete run from 2026-01-05 through 2026-01-08 [rule: findings.missed-runs]"} with input as base with input.findings as [] with input.missing as [gap]
	short := object.union(gap, {"last_day": "2026-01-07", "days": 3})
	count(deny) == 0 with input as base with input.findings as [] with input.missing as [short]
}

test_does_not_evaluate_other_check_evidence if {
	count(deny) == 0 with input as base with input.check as "unrelated"
}
