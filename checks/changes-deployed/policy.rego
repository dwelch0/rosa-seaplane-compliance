package checks.changes_deployed

import rego.v1

applies if input.check == "changes-deployed"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

overdue(timestamp) if {
	elapsed := time.parse_rfc3339_ns(input.collected_at) - time.parse_rfc3339_ns(timestamp)
	elapsed > input.expected.lag_minutes * time.parse_duration_ns("1m")
}

deny contains msg if {
	applies
	some merge in input.merges
	merge.matches_trigger
	merge.contained == false
	overdue(merge.merged_at)
	msg := with_rule("deployment.not-deployed", sprintf("%s (%s): merge #%d (%s, %d changed paths) is overdue for deployment", [input.target, input.region, merge.number, merge.sha, count(merge.files)]))
}

failure_not_recovered if input.successful == null

failure_not_recovered if {
	time.parse_rfc3339_ns(input.latest.started) > time.parse_rfc3339_ns(input.successful.started)
}

deny contains msg if {
	applies
	input.latest.status in {"failed", "stopped"}
	failure_not_recovered
	msg := with_rule("deployment.latest-failed", sprintf("%s (%s): latest execution started %s is %s", [input.target, input.region, input.latest.started, input.latest.status]))
}

deny contains msg if {
	applies
	input.latest.status == "in-progress"
	overdue(input.latest.started)
	msg := with_rule("deployment.stuck", sprintf("%s (%s): execution started %s is still running", [input.target, input.region, input.latest.started]))
}

has_applied_revision if {
	input.successful != null
	input.successful.sha != null
}

deny contains msg if {
	applies
	not has_applied_revision
	msg := with_rule("deployment.no-applied-record", sprintf("%s (%s): no verified applied revision in the latest successful execution", [input.target, input.region]))
}
