package checks.eks_audit_review

import rego.v1

day := "2026-01-02"
actor := "kubernetes:system:serviceaccount:example:controller"
hours := [{"start": sprintf("%sT%02d:00:00Z", [day, hour]), "events": 1} |
	some hour in numbers.range(0, 23)
]
base := {
	"check": "eks-audit-review", "target": "example", "covers_date": day,
	"coverage": {"hours": hours}, "groups": [], "incomplete": [],
	"expected": {"automation": [], "exceptions": []},
}
event(category) := {
	"actor": actor, "impersonated_user": "", "category": category, "node_authenticated": false,
	"count": 1, "first": "2026-01-02T00:00:00Z", "last": "2026-01-02T01:00:00Z",
}
automation := {
	"id": "controller", "actor": actor, "class": "service-account",
	"node_authenticated": false, "may_change_rbac": false,
}
exception := {"id": "shell", "subject": actor, "starts": "2026-01-01", "expires": "2026-01-03"}
exception_for(rule, subject) := object.union(exception, {"subject": sprintf("%s:%s", [rule, subject])})

result(groups, entries, exceptions) := out if {
	out := deny with input as object.union(base, {
		"groups": groups, "expected": {"automation": entries, "exceptions": exceptions},
	})
}

has(result, rule) if {
	some message in result
	endswith(message, sprintf("[rule: %s]", [rule]))
}

test_full_day_without_writes_is_complete if {
	count(deny) == 0 with input as base
}

test_repeated_hour_does_not_cover_a_silent_cluster if {
	duplicate := [hours[0] | some _ in numbers.range(0, 23)]
	found := deny with input as object.union(base, {"coverage": {"hours": duplicate}})
	has(found, "eks-audit.coverage-gap")
}

test_anonymous_access_always_denied if {
	found := result([event("anonymous")], [automation], [exception])
	has(found, "eks-audit.anonymous")
}

test_legacy_token_always_denied if {
	found := result([event("legacy-token")], [automation], [exception])
	has(found, "eks-audit.legacy-token")
}

test_ordinary_operations_do_not_trigger_security_attributes if {
	found := result([event("write")], [automation], [])
	not has(found, "eks-audit.anonymous")
	not has(found, "eks-audit.legacy-token")
}

test_interactive_requires_an_exception_even_for_automation if {
	has(result([event("interactive")], [automation], []), "eks-audit.interactive")
	exact := exception_for("eks-audit.interactive", actor)
	not has(result([event("interactive")], [automation], [exact]), "eks-audit.interactive")
	wildcard := exception_for("eks-audit.interactive", "kubernetes:system:serviceaccount:example:*")
	has(result([event("interactive")], [automation], [wildcard]), "eks-audit.interactive")
}

test_exception_matches_only_the_rule_actor_and_covered_day if {
	write := exception_for("eks-audit.unreviewed-writer", "kubernetes:system:serviceaccount:example:*")
	every invalid in [
		exception,
		object.union(write, {"expires": day}),
		object.union(write, {"starts": "2026-01-03"}),
	] {
		has(result([event("interactive")], [], [invalid]), "eks-audit.interactive")
		has(result([event("write")], [], [invalid]), "eks-audit.unreviewed-writer")
	}
	not has(result([event("write")], [], [write]), "eks-audit.unreviewed-writer")
	interactive := exception_for("eks-audit.interactive", actor)
	has(result([event("write")], [], [interactive]), "eks-audit.unreviewed-writer")
	has(result([event("interactive")], [], [write]), "eks-audit.interactive")
	has(result([event("rbac")], [automation], [write]), "eks-audit.rbac-change")
}

test_wildcard_rule_prefix_never_qualifies_for_an_exception if {
	every prefix in ["*", "eks-audit.*"] {
		wildcard := exception_for(prefix, actor)
		has(result([event("write")], [], [wildcard]), "eks-audit.unreviewed-writer")
		has(result([event("rbac")], [automation], [wildcard]), "eks-audit.rbac-change")
	}
}

test_wildcard_cannot_cross_identity_components if {
	broad := object.union(automation, {"actor": "kubernetes:system:*"})
	narrow := object.union(automation, {"actor": "kubernetes:system:serviceaccount:example:*"})
	has(result([event("write")], [broad], []), "eks-audit.unreviewed-writer")
	not has(result([event("write")], [narrow], []), "eks-audit.unreviewed-writer")
}

test_hosted_control_plane_pattern_requires_uuid_namespace if {
	uuid := "a1234567-b123-c456-d789-abcd123456ef"
	hex := "[0123456789abcdef]"
	pattern := concat("-", [concat("", [hex | some _ in numbers.range(1, count(part))]) | some part in split(uuid, "-")])
	prefix := "kubernetes:system:serviceaccount:cluster-"
	suffix := ":control-plane-operator"
	entry := object.union(automation, {"actor": concat("", [prefix, pattern, "-?*", suffix]), "may_change_rbac": true})
	hosted := object.union(event("rbac"), {"actor": concat("", [prefix, uuid, "-example", suffix])})
	other := object.union(event("rbac"), {"actor": concat("", [prefix, "admin-tools", suffix])})
	count(result([hosted], [entry], [])) == 0
	has(result([other], [entry], []), "eks-audit.unreviewed-writer")
}

test_node_authentication_is_required_when_declared if {
	node_actor := "iam:role/example-node"
	entry := object.union(automation, {"actor": "iam:role/*-node", "class": "node", "node_authenticated": true})
	spoof := object.union(event("write"), {"actor": node_actor})
	node := object.union(spoof, {"node_authenticated": true})
	has(result([spoof], [entry], []), "eks-audit.unreviewed-writer")
	not has(result([node], [entry], []), "eks-audit.unreviewed-writer")
}

test_rbac_permission_is_independent_of_write_approval if {
	has(result([event("rbac")], [automation], []), "eks-audit.rbac-change")
	permitted := object.union(automation, {"may_change_rbac": true})
	not has(result([event("rbac")], [permitted], []), "eks-audit.rbac-change")
	rbac := exception_for("eks-audit.rbac-change", actor)
	not has(result([event("rbac")], [automation], [rbac]), "eks-audit.rbac-change")
}

test_messages_only_describe_observed_impersonation if {
	found := result([event("interactive")], [], [])
	every msg in found { not contains(msg, "impersonating") }
	group := object.union(event("interactive"), {"impersonated_user": "example-user"})
	with_impersonation := result([group], [], [])
	some msg in with_impersonation
	contains(msg, "impersonating \"example-user\"")
}

test_operator_tool_write_and_rbac_class if {
	operator := object.union(automation, {"class": "operator-tool"})
	count(result([event("rbac"), event("write")], [operator], [])) == 0
	has(result([event("interactive")], [operator], []), "eks-audit.interactive")
}

test_row_cap_marks_incomplete_without_hiding_findings if {
	doc := object.union(base, {"incomplete": ["row cap"], "groups": [event("anonymous")]})
	found := deny with input as doc
	has(found, "eks-audit.incomplete")
	has(found, "eks-audit.anonymous")
	clean := deny with input as base
	not has(clean, "eks-audit.incomplete")
}

test_ignores_other_check_input if {
	doc := object.union(base, {"check": "other", "groups": [event("legacy-token")], "incomplete": ["row cap"]})
	count(deny) == 0 with input as doc
}
