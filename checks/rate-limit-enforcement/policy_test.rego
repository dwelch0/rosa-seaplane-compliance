package checks.rate_limit_enforcement

import rego.v1

rule := {"name": "example-alert", "health": "ok", "last_error": ""}
evaluation := {"interval_seconds": 60, "age_samples": 1440, "failure_samples": 1440,
	"oldest_seconds": 14, "newest_seconds": 2, "highest_failure_delta": 0}
scope := {"rules": [rule], "alert_peak": 0, "running_pods": ["api-one"],
	"enabled": [{"pod": "api-one", "value": 1}],
	"evaluation": evaluation, "expected": {"rules": ["example-alert"], "alert": "example-alert", "evaluation_samples": 1440}}
base := {"check": "rate-limit-enforcement", "target": "example", "observations": [scope]}

result(changes) := denials if {
	ev := object.union(base, {"observations": [object.union(scope, changes)]})
	denials := deny with input as ev
}

has(denials, rule_id) if {
	some msg in denials
	endswith(msg, sprintf("[rule: %s]", [rule_id]))
}

test_observed_healthy_rule_passes if {
	count(result({})) == 0
}

test_rule_requires_both_health_and_no_last_error if {
	err := object.union(rule, {"last_error": "query failed"})
	bad := object.union(rule, {"health": "err"})
	has(result({"rules": [err]}), "rate-limit.rule-unhealthy")
	has(result({"rules": [bad]}), "rate-limit.rule-unhealthy")
	has(result({"rules": []}), "rate-limit.rule-unhealthy")
	not has(result({}), "rate-limit.rule-unhealthy")
}

test_recorded_firing_fails if {
	has(result({"alert_peak": 1}), "rate-limit.fail-open-fired")
	not has(result({}), "rate-limit.fail-open-fired")
}

test_quiet_day_can_pass_with_proven_ruler_history if {
	count(result({"alert_peak": null})) == 0
}

test_missing_stale_or_failed_evaluations_do_not_prove_a_quiet_day if {
	every gap in [{"age_samples": 1439}, {"failure_samples": 1439}, {"interval_seconds": null},
		{"oldest_seconds": 61}, {"newest_seconds": -1}, {"highest_failure_delta": 1}] {
		has(result({"alert_peak": null, "evaluation": object.union(evaluation, gap)}), "rate-limit.no-telemetry")
	}
}

test_recorded_firing_preserves_finding_with_incomplete_ruler_history if {
	denials := result({"alert_peak": 1, "evaluation": object.union(evaluation, {"age_samples": 0})})
	has(denials, "rate-limit.fail-open-fired")
	has(denials, "rate-limit.no-telemetry")
}

test_running_pod_must_have_enablement_series if {
	has(result({"enabled": [{"pod": "unrelated", "value": 1}]}), "rate-limit.no-telemetry")
	has(result({"running_pods": []}), "rate-limit.no-telemetry")
	not has(result({}), "rate-limit.no-telemetry")
}

test_disabled_running_pod_fails if {
	has(result({"enabled": [{"pod": "api-one", "value": 0}]}), "rate-limit.disabled")
	not has(result({"enabled": [{"pod": "unrelated", "value": 0}]}), "rate-limit.disabled")
	not has(result({}), "rate-limit.disabled")
}
