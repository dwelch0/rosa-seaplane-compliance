package checks.eks_audit_review

import rego.v1

applies if input.check == "eks-audit-review"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

impersonation(user) := sprintf(", impersonating %q", [user]) if user != "" else := ""

activity(group) := sprintf("%s: %s (%d %s requests from %s to %s%s)", [
	input.target, group.actor, group.count, group.category, group.first, group.last, impersonation(group.impersonated_user),
])

matching_automation(group) := {entry |
	some entry in input.expected.automation
	glob.match(entry.actor, [":"], group.actor)
	not node_identity_missing(entry, group)
}

node_identity_missing(entry, group) if {
	entry.node_authenticated
	not group.node_authenticated
}

can_change_rbac(entry) if entry.may_change_rbac
can_change_rbac(entry) if entry.class == "operator-tool"

rbac_automation(group) if {
	some entry in matching_automation(group)
	can_change_rbac(entry)
}

effective_start(entry) := entry.starts if entry.starts != null else := input.covers_date

exception_matches(rule, actor, pattern) if {
	rule == "eks-audit.interactive"
	pattern == sprintf("%s:%s", [rule, actor])
}

exception_matches(rule, actor, pattern) if {
	rule != "eks-audit.interactive"
	prefix := sprintf("%s:", [rule])
	startswith(pattern, prefix)
	glob.match(trim_prefix(pattern, prefix), [":"], actor)
}

excepted(rule, group) if {
	some entry in input.expected.exceptions
	effective_start(entry) <= input.covers_date
	input.covers_date < entry.expires
	exception_matches(rule, group.actor, entry.subject)
}

deny contains msg if {
	applies
	hours := {hour.start | some hour in input.coverage.hours; hour.events > 0}
	count(hours) < 24
	msg := with_rule("eks-audit.coverage-gap", sprintf("%s: only %d UTC hours contained audit events", [input.target, count(hours)]))
}

deny contains msg if {
	applies
	some group in input.groups
	group.category == "anonymous"
	msg := with_rule("eks-audit.anonymous", activity(group))
}

deny contains msg if {
	applies
	some group in input.groups
	group.category == "legacy-token"
	msg := with_rule("eks-audit.legacy-token", activity(group))
}

deny contains msg if {
	applies
	some group in input.groups
	group.category == "interactive"
	not excepted("eks-audit.interactive", group)
	msg := with_rule("eks-audit.interactive", activity(group))
}

deny contains msg if {
	applies
	some group in input.groups
	group.category in {"write", "rbac"}
	count(matching_automation(group)) == 0
	not excepted("eks-audit.unreviewed-writer", group)
	msg := with_rule("eks-audit.unreviewed-writer", activity(group))
}

deny contains msg if {
	applies
	some group in input.groups
	group.category == "rbac"
	count(matching_automation(group)) > 0
	not rbac_automation(group)
	not excepted("eks-audit.rbac-change", group)
	msg := with_rule("eks-audit.rbac-change", activity(group))
}

deny contains msg if {
	applies
	count(input.incomplete) > 0
	msg := with_rule("eks-audit.incomplete", concat(", ", input.incomplete))
}
