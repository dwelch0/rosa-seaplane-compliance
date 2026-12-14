package checks.aws_privileged_roles

import rego.v1

grant := {"effect": "Allow", "actions": ["*"], "action_count": 1, "not_action": false, "resources": ["*"], "not_resource": false, "conditional": false}
trust := {"effect": "Allow", "conditional": false, "principals": {"aws": ["reviewed"], "federated": [], "service": []}}
role := {"type": "role", "name": "example-role", "policy_ids": ["one"], "max_session_seconds": 3600, "trust": [trust]}
approval := {"role": "example-role", "region": null, "trusted_principals": ["reviewed"]}

base := {
	"check": "aws-privileged-roles",
	"target": "example",
	"policies": {"one": [grant]},
	"principals": [role],
	"expected": {"approved": [approval], "threshold_seconds": 3600, "trust_exceptions": []},
}

test_reviewed_role_at_the_session_limit_passes if {
	count(deny) == 0 with input as base
}

test_admin_grant_with_explicit_deny_is_unapproved if {
	explicit_deny := object.union(grant, {"effect": "Deny", "actions": ["organizations:createaccount"]})
	unapproved := object.union(base.expected, {"approved": []})
	evidence := object.union(base, {"expected": unapproved, "policies": {"one": [grant, explicit_deny]}})
	denials := deny with input as evidence
	"example: role example-role has administrator-equivalent access [rule: privileged-roles.unapproved-admin]" in denials
}

test_not_action_admin_grant_applies_to_users_even_with_matching_role_approval if {
	allow := object.union(grant, {"not_action": true, "actions": ["organizations:*"]})
	user := {"type": "user", "name": role.name, "policy_ids": ["one"]}
	evidence := object.union(base, {"principals": [user], "policies": {"one": [allow]}})
	denials := deny with input as evidence
	denials == {"example: user example-role has administrator-equivalent access [rule: privileged-roles.unapproved-admin]"}
}

test_allow_all_with_mfa_is_still_administrative if {
	conditioned := object.union(grant, {"conditional": true})
	unapproved := object.union(base.expected, {"approved": []})
	evidence := object.union(base, {"expected": unapproved, "policies": {"one": [conditioned]}})
	"example: role example-role has administrator-equivalent access [rule: privileged-roles.unapproved-admin]" in deny with input as evidence
}

test_allow_all_with_not_resource_is_still_administrative if {
	exclusion := object.union(grant, {"not_resource": true, "resources": ["one-bucket"]})
	unapproved := object.union(base.expected, {"approved": []})
	evidence := object.union(base, {"expected": unapproved, "policies": {"one": [exclusion]}})
	"example: role example-role has administrator-equivalent access [rule: privileged-roles.unapproved-admin]" in deny with input as evidence
}

test_non_privileged_roles_do_not_trigger_admin_or_session_findings if {
	scoped := object.union(grant, {"resources": ["specific-resource"]})
	read_only := object.union(grant, {"actions": ["s3:Get*"]})
	unapproved := object.union(base.expected, {"approved": []})
	ordinary := object.union(role, {"max_session_seconds": 7200})
	evidence := object.union(base, {"expected": unapproved, "principals": [ordinary], "policies": {"one": [scoped, read_only]}})
	count(deny) == 0 with input as evidence
}

test_reviewed_role_still_has_session_threshold if {
	long := object.union(role, {"policy_ids": [], "max_session_seconds": 3601})
	evidence := object.union(base, {"principals": [long]})
	denials := deny with input as evidence
	denials == {"example: role example-role allows 3601-second sessions (limit 3600) [rule: privileged-roles.session-too-long]"}
}

test_conditioned_federated_trust_still_needs_approval if {
	conditioned := object.union(trust, {"conditional": true, "principals": {"aws": [], "service": [], "federated": ["other"]}})
	evidence := object.union(base, {"principals": [object.union(role, {"trust": [conditioned]})]})
	denials := deny with input as evidence
	denials == {"example: role example-role trusts unapproved federated principal other [rule: privileged-roles.trust-unapproved]"}
}

test_nonprivileged_role_still_cannot_trust_wildcard if {
	wildcard := object.union(trust, {"principals": {"aws": ["*"], "federated": [], "service": []}})
	ordinary := object.union(role, {"name": "reader", "policy_ids": [], "trust": [wildcard]})
	evidence := object.union(base, {"principals": [ordinary]})
	denials := deny with input as evidence
	denials == {"example: role reader trusts a wildcard principal [rule: privileged-roles.trust-wildcard]"}
}

test_wildcard_in_deny_does_not_count_as_trust if {
	wildcard := object.union(trust, {"effect": "Deny", "principals": {"aws": ["*"], "federated": [], "service": []}})
	evidence := object.union(base, {"principals": [object.union(role, {"trust": [trust, wildcard]})]})
	count(deny) == 0 with input as evidence
}

test_named_iam_trust_exception_requires_a_condition if {
	conditioned := object.union(trust, {"conditional": true, "principals": {"aws": ["*"], "federated": [], "service": []}})
	expected := object.union(base.expected, {"trust_exceptions": [role.name]})
	allowed := object.union(base, {"expected": expected, "principals": [object.union(role, {"trust": [conditioned]})]})
	count(deny) == 0 with input as allowed

	unconditional := object.union(conditioned, {"conditional": false})
	denials := deny with input as object.union(allowed, {"principals": [object.union(role, {"trust": [unconditional]})]})
	"example: role example-role trusts a wildcard principal [rule: privileged-roles.trust-wildcard]" in denials
}

test_regional_role_approval_does_not_exempt_account_global_grant_or_trust if {
	regional := object.union(approval, {"region": "example-region"})
	expected := object.union(base.expected, {"approved": [regional]})
	denials := deny with input as object.union(base, {"expected": expected})
	denials == {
		"example: role example-role has administrator-equivalent access [rule: privileged-roles.unapproved-admin]",
		"example: role example-role trusts unapproved aws principal reviewed [rule: privileged-roles.trust-unapproved]",
	}
}
