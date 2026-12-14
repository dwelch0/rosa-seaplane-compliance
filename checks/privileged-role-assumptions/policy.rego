package checks.privileged_role_assumptions

import rego.v1

applies if input.check == "privileged-role-assumptions"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

applies_to(region, _) if region == null
applies_to(region, observed) if region == observed

eligible(event) := {entry |
	some entry in input.expected.approved
	entry.role == event.role
	applies_to(entry.region, event.region)
}

caller_approved(event) if {
	some entry in eligible(event)
	some pattern in entry.callers
	glob.match(pattern, [":", "/"], event.caller)
}

session_limit(event) := min(array.concat([input.expected.threshold_seconds],
	[entry.session_limit_seconds | some entry in eligible(event)]))

wide_resources(statement) if statement.not_resource
wide_resources(statement) if "*" in statement.resources
wide_actions(statement) if statement.not_action
wide_actions(statement) if "*" in statement.actions
wide_actions(statement) if "iam:*" in statement.actions

privileged(role) if {
	some id in input.roles[role].policy_ids
	some statement in input.policies[id]
	statement.effect == "Allow"
	wide_resources(statement)
	wide_actions(statement)
}

privileged(role) if {
	some entry in input.expected.approved
	entry.role == role
}

unapproved contains event if {
	some event in input.assumptions
	privileged(event.role)
	not caller_approved(event)
}

overlong contains event if {
	some event in input.assumptions
	privileged(event.role)
	event.duration_seconds != null
	event.duration_seconds > session_limit(event)
}

group_by_caller(events) := {group: matches |
	groups := {{"role": event.role, "caller": event.caller} | some event in events}
	some group in groups
	matches := {event | some event in events; event.role == group.role; event.caller == group.caller}
}

session_message(group, events) := sprintf("%s: caller %s assumed %s in %d session(s), from %s to %s (source identities: %s)", [
	input.target, group.caller, group.role, count(events), min(times), max(times), concat(", ", identities),
]) if {
	times := {event.time | some event in events}
	identities := {event.source_identity | some event in events; event.source_identity != null}
}

deny contains msg if {
	applies
	some group, events in group_by_caller(unapproved)
	msg := with_rule("assumptions.unapproved-caller", session_message(group, events))
}

deny contains msg if {
	applies
	some group, events in group_by_caller(overlong)
	durations := {event.duration_seconds | some event in events}
	limits := {session_limit(event) | some event in events}
	msg := with_rule("assumptions.session-too-long", sprintf("%s, maximum %d seconds (limits %v)", [session_message(group, events), max(durations), sort(limits)]))
}

deny contains msg if {
	applies
	some reason in input.incomplete
	msg := with_rule("assumptions.incomplete", reason)
}
