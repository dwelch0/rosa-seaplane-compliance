package checks.aws_best_practices

import rego.v1

applies if input.check == "aws-best-practices"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

excepted(region, finding) if {
	some entry in input.expected.exceptions
	entry.region in {null, region}
	glob.match(entry.subject, [":", "/"], sprintf("%s:%s", [finding.control, finding.resource]))
}

deny contains msg if {
	applies
	some region in input.regions
	some finding in region.findings
	finding.severity in input.expected.fail_severities
	not excepted(region.region, finding)
	msg := with_rule("best-practices.failed", sprintf("%s %s %s (%s) %s", [
		region.region, finding.severity, finding.control, finding.title, finding.resource,
	]))
}
