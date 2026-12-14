package checks.findings_resolved_in_time

import rego.v1

applies if input.check == "findings-resolved-in-time"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

subject(finding) := finding.resource_key if finding.resource_key != null
else := "all observations for this rule"

event_context(finding) := sprintf(", event day %s", [finding.event_day]) if finding.event_day != null
else := ""

deny contains msg if {
	applies
	some finding in input.findings
	finding.closed_at == null
	deadline := input.expected.deadline_days[finding.kind]
	age := time.parse_rfc3339_ns(input.collected_at) - time.parse_rfc3339_ns(finding.first_seen)
	age > deadline * time.parse_duration_ns("24h")
	msg := with_rule("findings.overdue", sprintf("%s / %s / %s (%s%s) has been open more than %d days since %s (last observed %s)", [
		finding.check, finding.target, finding.rule, subject(finding), event_context(finding), deadline, finding.first_seen, finding.last_seen,
	]))
}

deny contains msg if {
	applies
	some gap in input.missing
	gap.days > input.expected.missed_run_days
	msg := with_rule("findings.missed-runs", sprintf("%d days without a complete run from %s through %s", [
		gap.days, gap.first_day, gap.last_day,
	]))
}
