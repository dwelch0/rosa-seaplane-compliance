package checks.aws_identity_baseline

import rego.v1

base_finding := {"resource": "arn:aws:iam::example:root/example-resource", "status": "PASSED", "updated_at": "2026-01-02T03:04:05Z"}
base_control := {"id": "IAM.4", "scope": "account", "enabled": true, "title": "Root access key",
	"severity": "HIGH", "findings": [base_finding]}
base := {"check": "aws-identity-baseline", "regions": [{"region": "us-west-2", "controls": [base_control], "unused_access": []}],
	"expected": {"exceptions": []}}

at_control(changes) := object.union(base, {"regions": [{"region": "us-west-2",
	"controls": [object.union(base_control, changes)], "unused_access": []}]})

failures_with_exceptions(resource, exceptions) := object.union(at_control({"findings": [
	object.union(base_finding, {"status": "FAILED", "resource": resource}),
]}), {"expected": {"exceptions": exceptions}})

test_disabled_control_is_incomplete if {
	count(deny) == 0 with input as base
	result := deny with input as at_control({"enabled": false})
	result == {"us-west-2 IAM.4 (Root access key) is disabled [rule: controls.not-enabled]"}
}

test_missing_account_control_and_empty_resource_scope if {
	result := deny with input as at_control({"findings": []})
	result == {"us-west-2 IAM.4 (Root access key) has no account finding [rule: controls.not-assessed]"}
	count(deny) == 0 with input as at_control({"scope": "resource", "findings": []})
}

test_warning_and_unavailable_findings_are_incomplete if {
	every status in {"WARNING", "NOT_AVAILABLE"} {
		result := deny with input as at_control({"findings": [object.union(base_finding, {"status": status})]})
		result == {sprintf("us-west-2 IAM.4 (Root access key) %s reports %s [rule: controls.not-assessed]",
			[base_finding.resource, status])}
	}
	count(deny) == 0 with input as base
}

test_unapproved_failure_names_region_control_title_and_resource if {
	result := deny with input as failures_with_exceptions(base_finding.resource, [])
	result == {sprintf("us-west-2 IAM.4 (Root access key) %s [rule: controls.failed]", [base_finding.resource])}
	count(deny) == 0 with input as base
}

test_exception_is_control_and_region_scoped if {
	match := {"region": "us-west-2", "subject": "IAM.4:arn:aws:iam::example:root/example-*"}
	count(deny) == 0 with input as failures_with_exceptions(base_finding.resource, [match])
	count(deny) == 0 with input as failures_with_exceptions(base_finding.resource, [object.union(match, {"region": null})])
	count(deny) == 1 with input as failures_with_exceptions(base_finding.resource, [object.union(match, {"region": "us-west-1"})])
	count(deny) == 1 with input as failures_with_exceptions(base_finding.resource,
		[object.union(match, {"subject": "IAM.5:arn:aws:iam::example:root/example-*"})])
}

test_exception_wildcard_cannot_cross_resource_boundaries if {
	match := {"region": null, "subject": "IAM.4:arn:aws:iam::example:root/example-*"}
	count(deny) == 0 with input as failures_with_exceptions(base_finding.resource, [match])
	count(deny) == 1 with input as failures_with_exceptions("arn:aws:iam::example:root/example-resource/key", [match])
	count(deny) == 1 with input as failures_with_exceptions("arn:aws:iam::example:root/example-resource:other", [match])
}

test_policy_ignores_other_checks if {
	evidence := failures_with_exceptions(base_finding.resource, [])
	count(deny) == 0 with input as object.union(evidence, {"check": "unrelated"})
}

test_active_unused_access_is_reported_with_region_and_type if {
	observation := {"resource": "example-role", "kind": "unused-role"}
	evidence := object.union(base, {"regions": [object.union(base.regions[0], {"unused_access": [observation]})]})
	result := deny with input as evidence
	result == {"In us-west-2, example-role has an IAM Access Analyzer unused-role finding [rule: access.unused]"}
	count(deny) == 0 with input as base
	count(deny) == 0 with input as object.union(evidence, {"check": "unrelated"})
}
