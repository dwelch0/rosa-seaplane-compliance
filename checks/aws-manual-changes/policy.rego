package checks.aws_manual_changes

import rego.v1

applies if input.check == "aws-manual-changes"

sensitive := {
	"cloudtrail.amazonaws.com:StopLogging",
	"cloudtrail.amazonaws.com:DeleteTrail",
	"cloudtrail.amazonaws.com:UpdateTrail",
	"cloudtrail.amazonaws.com:PutEventSelectors",
	"ec2.amazonaws.com:DeleteFlowLogs",
	"kms.amazonaws.com:DisableKey",
	"kms.amazonaws.com:ScheduleKeyDeletion",
	"s3.amazonaws.com:PutBucketPolicy",
	"s3.amazonaws.com:DeleteBucketPolicy",
	"s3.amazonaws.com:DeletePublicAccessBlock",
	"s3.amazonaws.com:PutPublicAccessBlock",
	"s3.amazonaws.com:DeleteBucketPublicAccessBlock",
	"s3.amazonaws.com:PutBucketPublicAccessBlock",
	"s3control.amazonaws.com:DeletePublicAccessBlock",
	"s3control.amazonaws.com:PutPublicAccessBlock",
	"ec2.amazonaws.com:AuthorizeSecurityGroupIngress",
	"ec2.amazonaws.com:AuthorizeSecurityGroupEgress",
	"iam.amazonaws.com:CreateUser",
	"iam.amazonaws.com:CreateRole",
	"iam.amazonaws.com:CreateAccessKey",
	"iam.amazonaws.com:AttachRolePolicy",
	"iam.amazonaws.com:PutRolePolicy",
	"iam.amazonaws.com:UpdateAssumeRolePolicy",
	"signin.amazonaws.com:ConsoleLogin",
	"ssm.amazonaws.com:StartSession",
	"rds.amazonaws.com:DeleteDBInstance",
	"dynamodb.amazonaws.com:DeleteTable",
	"dynamodb.amazonaws.com:UpdateContinuousBackups",
}

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

matches_region(scope, _) if scope == null
matches_region(scope, region) if scope == region

approvals(actor, region) := {entry |
	some entry in input.expected.automation
	entry.status == "approved"
	entry.actor == actor
	matches_region(entry.region, region)
}

allowed(actor, region, event) if {
	some entry in approvals(actor, region)
	event in entry.allowed_sensitive_events
}

event(change) := sprintf("%s:%s", [change.event_source, change.event_name])

activity(region, change) := sprintf("%s in %s: %s performed %s %d time(s), %s to %s", [
	input.target, region, change.actor, event(change), change.count, change.first, change.last,
])

deny contains msg if {
	applies
	some scan in input.scans
	some change in scan.changes
	not startswith(change.actor, "aws-service:")
	count(approvals(change.actor, scan.region)) == 0
	msg := with_rule("cloud-changes.unreviewed-writer", activity(scan.region, change))
}

deny contains msg if {
	applies
	some scan in input.scans
	some change in scan.changes
	event(change) in sensitive
	not allowed(change.actor, scan.region, event(change))
	msg := with_rule("cloud-changes.sensitive-change", activity(scan.region, change))
}

deny contains msg if {
	applies
	some reason in input.incomplete
	msg := with_rule("cloud-changes.incomplete", reason)
}
