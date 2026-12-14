package checks.aws_identity_baseline

import rego.v1

applies if input.check == "aws-identity-baseline"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

control_label(region, control) := sprintf("%s %s (%s)", [region, control.id, control.title])

excepted(region, control, finding) if {
	some entry in input.expected.exceptions
	entry.region in {null, region}
	subject := sprintf("%s:%s", [control.id, finding.resource])
	glob.match(entry.subject, [":", "/"], subject)
}

deny contains msg if {
	applies
	some region in input.regions
	some control in region.controls
	not control.enabled
	msg := with_rule("controls.not-enabled", sprintf("%s is disabled", [control_label(region.region, control)]))
}

deny contains msg if {
	applies
	some region in input.regions
	some control in region.controls
	control.scope == "account"
	count(control.findings) == 0
	msg := with_rule("controls.not-assessed", sprintf("%s has no account finding", [control_label(region.region, control)]))
}

deny contains msg if {
	applies
	some region in input.regions
	some control in region.controls
	some finding in control.findings
	finding.status in {"WARNING", "NOT_AVAILABLE"}
	msg := with_rule("controls.not-assessed", sprintf("%s %s reports %s", [
		control_label(region.region, control), finding.resource, finding.status,
	]))
}

deny contains msg if {
	applies
	some region in input.regions
	some control in region.controls
	some finding in control.findings
	finding.status == "FAILED"
	not excepted(region.region, control, finding)
	msg := with_rule("controls.failed", sprintf("%s %s", [control_label(region.region, control), finding.resource]))
}

deny contains msg if {
	applies
	some region in input.regions
	some finding in region.unused_access
	msg := with_rule("access.unused", sprintf("In %s, %s has an IAM Access Analyzer %s finding", [
		region.region, finding.resource, finding.kind,
	]))
}
