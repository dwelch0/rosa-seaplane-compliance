package checks.aws_best_practices

import rego.v1

base_finding := {"control": "KMS.3", "resource": "arn:aws:kms:us-west-2::key/example-key",
	"title": "KMS key scheduled for deletion", "severity": "HIGH"}
base := {"check": "aws-best-practices", "regions": [{"region": "us-west-2", "findings": [base_finding]}],
	"expected": {"fail_severities": ["HIGH", "CRITICAL"], "exceptions": []}}

test_failure_denies_only_configured_severities if {
	result := deny with input as base
	result == {sprintf("us-west-2 HIGH KMS.3 (KMS key scheduled for deletion) %s [rule: best-practices.failed]", [base_finding.resource])}
	report_only := object.union(base, {"regions": [{"region": "us-west-2", "findings": [object.union(base_finding, {"severity": "LOW"})]}]})
	count(deny) == 0 with input as report_only
}

test_exception_is_scoped_to_region_control_and_resource_component if {
	match := {"subject": "KMS.3:arn:aws:kms:us-west-2::key/example-*", "region": "us-west-2"}
	count(deny) == 0 with input as base with input.expected.exceptions as [match]
	count(deny) == 0 with input as base with input.expected.exceptions as [object.union(match, {"region": null})]
	count(deny) == 1 with input as base with input.expected.exceptions as [object.union(match, {"region": "us-west-1"})]
	count(deny) == 1 with input as base with input.expected.exceptions as [object.union(match, {"subject": "KMS.4:arn:aws:kms:us-west-2::key/example-*"})]
	deep := object.union(base, {"regions": [{"region": "us-west-2", "findings": [object.union(base_finding, {"resource": concat("/", [base_finding.resource, "other"])})]}]})
	count(deny) == 1 with input as deep with input.expected.exceptions as [match]
}

test_empty_inventory_and_unrelated_evidence_pass if {
	count(deny) == 0 with input as base with input.regions as [{"region": "us-west-2", "findings": []}]
	count(deny) == 0 with input as base with input.check as "unrelated"
}
