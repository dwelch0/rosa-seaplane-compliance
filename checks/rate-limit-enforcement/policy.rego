package checks.rate_limit_enforcement

import rego.v1

applies if input.check == "rate-limit-enforcement"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

matching_rules(observed, name) := [rule | some rule in observed.rules; rule.name == name]

deny contains msg if {
	applies
	some observed in input.observations
	some name in observed.expected.rules
	count(matching_rules(observed, name)) == 0
	msg := with_rule("rate-limit.rule-unhealthy", sprintf("%s: rule %s is missing", [input.target, name]))
}

unhealthy(rule) if rule.health != "ok"
unhealthy(rule) if rule.last_error != ""

deny contains msg if {
	applies
	some observed in input.observations
	some name in observed.expected.rules
	some rule in matching_rules(observed, name)
	unhealthy(rule)
	msg := with_rule("rate-limit.rule-unhealthy", sprintf("%s: rule %s has health %s and last error %q", [input.target, name, rule.health, rule.last_error]))
}

deny contains msg if {
	applies
	some observed in input.observations
	observed.alert_peak == 1
	msg := with_rule("rate-limit.fail-open-fired", sprintf("%s: %s fired during the UTC day", [input.target, observed.expected.alert]))
}

deny contains msg if {
	applies
	some observed in input.observations
	some sample in observed.enabled
	sample.pod in observed.running_pods
	sample.value == 0
	msg := with_rule("rate-limit.disabled", sprintf("%s: running pod %s reported a disabled limiter", [input.target, sample.pod]))
}

evaluation_complete(observed) if {
	eval := observed.evaluation
	eval.interval_seconds != null
	eval.age_samples == observed.expected.evaluation_samples
	eval.failure_samples == observed.expected.evaluation_samples
	eval.newest_seconds >= 0
	eval.oldest_seconds <= eval.interval_seconds
	eval.highest_failure_delta == 0
}

missing_telemetry contains "ruler history does not prove evaluation throughout the UTC day without failures" if {
	some observed in input.observations
	not evaluation_complete(observed)
}

missing_telemetry contains "no running pod series" if {
	some observed in input.observations
	count(observed.running_pods) == 0
}

missing_telemetry contains sprintf("running pod %s has no enablement series", [pod]) if {
	some observed in input.observations
	some pod in observed.running_pods
	not pod in {sample.pod | some sample in observed.enabled}
}

deny contains msg if {
	applies
	some gap in missing_telemetry
	msg := with_rule("rate-limit.no-telemetry", sprintf("%s: %s", [input.target, gap]))
}
