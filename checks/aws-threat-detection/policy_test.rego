package checks.aws_threat_detection

import rego.v1

base_finding := {"resource": "arn:aws:guardduty:us-west-2:example:detector/example-resource", "status": "PASSED", "updated_at": "2026-01-02T03:04:05Z"}
base_control := {"id": "GuardDuty.1", "scope": "account", "enabled": true, "title": "GuardDuty availability",
	"severity": "HIGH", "findings": [base_finding]}
base := {"check": "aws-threat-detection", "regions": [{"region": "us-west-2", "controls": [base_control]}],
	"expected": {"exceptions": []}}

at_control(changes) := object.union(base, {"regions": [{"region": "us-west-2",
	"controls": [object.union(base_control, changes)]}]})

failures_with_exceptions(resource, exceptions) := object.union(at_control({"findings": [
	object.union(base_finding, {"status": "FAILED", "resource": resource}),
]}), {"expected": {"exceptions": exceptions}})

test_disabled_control_is_incomplete if {
	count(deny) == 0 with input as base
	result := deny with input as at_control({"enabled": false})
	result == {"us-west-2 GuardDuty.1 (GuardDuty availability) is disabled [rule: controls.not-enabled]"}
}

test_missing_account_control_and_empty_resource_scope if {
	result := deny with input as at_control({"findings": []})
	result == {"us-west-2 GuardDuty.1 (GuardDuty availability) has no account finding [rule: controls.not-assessed]"}
	count(deny) == 0 with input as at_control({"scope": "resource", "findings": []})
}

test_warning_and_unavailable_findings_are_incomplete if {
	every status in {"WARNING", "NOT_AVAILABLE"} {
		result := deny with input as at_control({"findings": [object.union(base_finding, {"status": status})]})
		result == {sprintf("us-west-2 GuardDuty.1 (GuardDuty availability) %s reports %s [rule: controls.not-assessed]",
			[base_finding.resource, status])}
	}
	count(deny) == 0 with input as base
}

test_unapproved_failure_names_region_control_title_and_resource if {
	result := deny with input as failures_with_exceptions(base_finding.resource, [])
	result == {sprintf("us-west-2 GuardDuty.1 (GuardDuty availability) %s [rule: controls.failed]", [base_finding.resource])}
	count(deny) == 0 with input as base
}

test_exception_is_control_and_region_scoped if {
	match := {"region": "us-west-2", "subject": "GuardDuty.1:arn:aws:guardduty:us-west-2:example:detector/example-*"}
	count(deny) == 0 with input as failures_with_exceptions(base_finding.resource, [match])
	count(deny) == 0 with input as failures_with_exceptions(base_finding.resource, [object.union(match, {"region": null})])
	count(deny) == 1 with input as failures_with_exceptions(base_finding.resource, [object.union(match, {"region": "us-west-1"})])
	count(deny) == 1 with input as failures_with_exceptions(base_finding.resource,
		[object.union(match, {"subject": "GuardDuty.5:arn:aws:guardduty:us-west-2:example:detector/example-*"})])
}

test_exception_wildcard_cannot_cross_resource_boundaries if {
	match := {"region": null, "subject": "GuardDuty.1:arn:aws:guardduty:us-west-2:example:detector/example-*"}
	count(deny) == 0 with input as failures_with_exceptions(base_finding.resource, [match])
	count(deny) == 1 with input as failures_with_exceptions("arn:aws:guardduty:us-west-2:example:detector/example-resource/key", [match])
	count(deny) == 1 with input as failures_with_exceptions("arn:aws:guardduty:us-west-2:example:detector/example-resource:other", [match])
}

test_policy_ignores_other_checks if {
	evidence := failures_with_exceptions(base_finding.resource, [])
	count(deny) == 0 with input as object.union(evidence, {"check": "unrelated"})
}
