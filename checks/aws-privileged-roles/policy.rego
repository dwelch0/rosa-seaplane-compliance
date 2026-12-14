package checks.aws_privileged_roles

import rego.v1

applies if input.check == "aws-privileged-roles"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

admin_equivalent(principal) if {
	some id in principal.policy_ids
	some statement in input.policies[id]
	statement.effect == "Allow"
	wide_resources(statement)
	admin_action(statement)
}

wide_resources(statement) if statement.not_resource
wide_resources(statement) if "*" in statement.resources

admin_action(statement) if statement.not_action

admin_action(statement) if {
	not statement.not_action
	some action in statement.actions
	action in {"*", "iam:*"}
}

approvals(role) := {entry |
	some entry in input.expected.approved
	entry.role == role.name
}

role_approved(principal) if {
	principal.type == "role"
	some entry in approvals(principal)
	entry.region == null
}
privileged(role) if admin_equivalent(role)
privileged(role) if count(approvals(role)) > 0

trust_approved(role, principal) if {
	some entry in approvals(role)
	entry.region == null
	principal in entry.trusted_principals
}

conditional_trust_exception(role, trust, principal) if {
	principal == "*"
	trust.conditional
	role.name in input.expected.trust_exceptions
}

deny contains msg if {
	applies
	some principal in input.principals
	admin_equivalent(principal)
	not role_approved(principal)
	msg := with_rule("privileged-roles.unapproved-admin", sprintf("%s: %s %s has administrator-equivalent access", [input.target, principal.type, principal.name]))
}

deny contains msg if {
	applies
	some role in input.principals
	role.type == "role"
	privileged(role)
	role.max_session_seconds > input.expected.threshold_seconds
	msg := with_rule("privileged-roles.session-too-long", sprintf("%s: role %s allows %d-second sessions (limit %d)", [input.target, role.name, role.max_session_seconds, input.expected.threshold_seconds]))
}

deny contains msg if {
	applies
	some role in input.principals
	role.type == "role"
	privileged(role)
	some trust in role.trust
	trust.effect == "Allow"
	some kind in {"aws", "federated"}
	some principal in trust.principals[kind]
	not trust_approved(role, principal)
	not conditional_trust_exception(role, trust, principal)
	msg := with_rule("privileged-roles.trust-unapproved", sprintf("%s: role %s trusts unapproved %s principal %s", [input.target, role.name, kind, principal]))
}

deny contains msg if {
	applies
	some role in input.principals
	role.type == "role"
	some trust in role.trust
	trust.effect == "Allow"
	some kind in {"aws", "service", "federated"}
	"*" in trust.principals[kind]
	not conditional_trust_exception(role, trust, "*")
	msg := with_rule("privileged-roles.trust-wildcard", sprintf("%s: role %s trusts a wildcard principal", [input.target, role.name]))
}
