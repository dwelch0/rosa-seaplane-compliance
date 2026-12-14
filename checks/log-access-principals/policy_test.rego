package checks.log_access_principals

import rego.v1

reader := {"principal": "iam:role/example-job", "policies": ["allow", "deny"], "boundary": null}
access := {"action": "logs:startquery", "allow": ["allow"], "deny": []}
group := {"group": "/example/audit", "region": "us-east-1", "intersections": [access]}
approval := {"principal": reader.principal, "region": group.region, "groups": [group.group]}
base := {"check": "log-access-principals", "groups": [group], "principals": [reader], "expected": {"readers": []}}

test_unapproved_reader_and_approved_reader if {
	result := deny with input as base
	result == {"iam:role/example-job has a policy allowing logs:startquery on /example/audit in us-east-1 without a reviewed approval [rule: log-access.unapproved-reader]"}
	count(deny) == 0 with input as base with input.expected.readers as [approval]
}

test_approval_is_exact_and_region_scoped if {
	wrong_principal := object.union(approval, {"principal": "iam:role/example-job-other"})
	wrong_group := object.union(approval, {"groups": ["/example/audit-extra"]})
	wrong_region := object.union(approval, {"region": "us-west-2"})
	count(deny) == 1 with input as base with input.expected.readers as [wrong_principal, wrong_group, wrong_region]
}

test_deny_only_applies_to_the_matched_access if {
	blocked := object.union(access, {"deny": ["deny"]})
	stream := object.union(access, {"action": "logs:getlogevents"})
	denied_group := object.union(group, {"intersections": [blocked]})
	other_grant := object.union(group, {"intersections": [blocked, stream]})
	count(deny) == 0 with input as base with input.groups as [denied_group]
	result := deny with input as base with input.groups as [other_grant]
	some finding in result
	contains(finding, "logs:getlogevents")
	not contains(finding, "logs:startquery")
}

test_boundary_blocks_only_resources_outside_its_grants if {
	bounded := object.union(reader, {"boundary": "boundary"})
	granted := object.union(access, {"allow": ["allow", "boundary"]})
	boundary_deny := object.union(granted, {"deny": ["boundary"]})
	count(deny) == 0 with input as base with input.principals as [bounded]
	count(deny) == 1 with input as base with input.principals as [bounded] with input.groups as [object.union(group, {"intersections": [granted]})]
	count(deny) == 0 with input as base with input.principals as [bounded] with input.groups as [object.union(group, {"intersections": [boundary_deny]})]
}

test_another_check_and_empty_declared_groups_are_ignored if {
	count(deny) == 0 with input as base with input.check as "unrelated"
	count(deny) == 0 with input as base with input.groups as []
}
