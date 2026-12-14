package checks.automated_log_review_coverage

import rego.v1

applies if input.check == "automated-log-review-coverage"

with_rule(rule, message) := sprintf("%s [rule: %s]", [message, rule])

routed(region, source) if {
	some route in region.routes
	route.enabled
	source in route.matched_sources
	count(route.targets) > 0
}

deny contains msg if {
	applies
	some region in input.regions
	some source in input.expected.finding_sources
	not routed(region, source)
	filtered := {route.name |
		some route in region.routes
		route.enabled
		count(route.targets) > 0
		source in route.filtered_sources
	}
	msg := with_rule("review.findings-not-routed", sprintf("%s has no enabled target proven to receive %s findings of %s severity or higher in %s (%d enabled routes filter some out)", [
		input.target, source, input.expected.finding_min_severity, region.region, count(filtered),
	]))
}

receiver_gap(topic) if topic.total == 0

receiver_gap(topic) if topic.confirmed < topic.total

deny contains msg if {
	applies
	some topic in input.topics
	receiver_gap(topic)
	msg := with_rule("review.unconfirmed-receiver", sprintf("Notification topic %s has %d confirmed receivers of %d configured", [
		topic.arn, topic.confirmed, topic.total,
	]))
}

active_actions(alarm) if {
	alarm.enabled
	count(alarm.alarm_actions) > 0
}

deny contains msg if {
	applies
	some region in input.regions
	some alarm in region.alarms
	not active_actions(alarm)
	msg := with_rule("review.alarm-without-action", sprintf("Alarm %s in %s has no enabled action for its alarm state", [alarm.name, region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	some alarm in region.alarms
	alarm.state == "insufficient-data"
	elapsed := time.parse_rfc3339_ns(input.collected_at) - time.parse_rfc3339_ns(alarm.state_since)
	elapsed > input.expected.insufficient_data_hours * time.parse_duration_ns("1h")
	msg := with_rule("review.alarm-stuck", sprintf("Alarm %s in %s has had insufficient data since %s", [
		alarm.name, region.region, alarm.state_since,
	]))
}
