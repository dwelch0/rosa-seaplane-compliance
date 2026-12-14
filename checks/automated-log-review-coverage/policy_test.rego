package checks.automated_log_review_coverage

import rego.v1

route := {"name": "example-route", "enabled": true, "matched_sources": ["guardduty", "security-hub"],
	"filtered_sources": [], "targets": ["example-topic"]}
alarm := {"name": "example-alarm", "enabled": true, "state": "ok",
	"state_since": "2026-12-01T04:30:00Z", "alarm_actions": ["example-topic"]}
region := {"region": "us-east-1", "routes": [route], "alarms": [alarm]}
topic := {"arn": "example-topic", "total": 1, "confirmed": 1}
base := {"check": "automated-log-review-coverage", "target": "example", "collected_at": "2026-12-02T05:30:00Z",
	"regions": [region], "topics": [topic],
	"expected": {"finding_sources": ["guardduty", "security-hub"], "finding_min_severity": "high", "insufficient_data_hours": 24}}

with_route(changes) := object.union(base, {"regions": [object.union(region, {"routes": [object.union(route, changes)]})]})

with_alarm(changes) := object.union(base, {"regions": [object.union(region, {"alarms": [object.union(alarm, changes)]})]})

test_active_proven_routes_alarm_actions_and_receivers_pass if {
	count(deny) == 0 with input as base
	count(deny) == 0 with input as base with input.check as "unrelated"
}

test_each_source_needs_a_route if {
	result := deny with input as with_route({"matched_sources": ["guardduty"], "filtered_sources": ["security-hub"]})
	result == {"example has no enabled target proven to receive security-hub findings of high severity or higher in us-east-1 (1 enabled routes filter some out) [rule: review.findings-not-routed]"}
}

test_disabled_or_targetless_routes_do_not_count if {
	count(deny) == 2 with input as with_route({"enabled": false})
	count(deny) == 2 with input as with_route({"targets": []})
}

test_pending_and_empty_topics_deny if {
	result := deny with input as base with input.topics as [object.union(topic, {"total": 2})]
	result == {"Notification topic example-topic has 1 confirmed receivers of 2 configured [rule: review.unconfirmed-receiver]"}
	count(deny) == 1 with input as base with input.topics as [object.union(topic, {"total": 0, "confirmed": 0})]
	count(deny) == 0 with input as base with input.topics as []
}

test_enabled_alarm_without_alarm_state_actions_cannot_pass if {
	result := deny with input as with_alarm({"alarm_actions": []})
	result == {"Alarm example-alarm in us-east-1 has no enabled action for its alarm state [rule: review.alarm-without-action]"}
	count(deny) == 1 with input as with_alarm({"enabled": false})
}

test_only_stale_insufficient_data_denies if {
	result := deny with input as with_alarm({"state": "insufficient-data"})
	result == {"Alarm example-alarm in us-east-1 has had insufficient data since 2026-12-01T04:30:00Z [rule: review.alarm-stuck]"}
	count(deny) == 0 with input as with_alarm({"state": "insufficient-data", "state_since": "2026-12-01T05:30:00Z"})
}
