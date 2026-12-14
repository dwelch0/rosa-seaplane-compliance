package checks.node_image_baseline

import rego.v1

pin := {"region": "eu-west-1", "cluster": "fixture-cluster", "image": "ami-aaaaaaaa"}
fallback := {"region": "eu-west-1", "cluster": "fixture-cluster", "image": null}
node := {"id": "i-example", "clusters": ["fixture-cluster"], "image_id": "ami-aaaaaaaa",
	"metadata_hops": 1, "launch_time": "2026-01-01T00:00:00Z", "role": "fixture-role"}
region := {"name": "eu-west-1", "nodes": [node],
	"images": {"ami-aaaaaaaa": {"name": "image-example", "owner_alias": "example-owner"}}}
base := {"check": "node-image-baseline", "collected_at": "2026-01-22T00:00:00Z", "regions": [region],
	"roles": {"fixture-role": {"session_statements": []}},
	"expected": {"pins": [pin], "exceptions": [], "owners": {"example-owner": ["image-*"]}, "max_age_days": 21}}

with_node(changes) := [object.union(region, {"nodes": [object.union(node, changes)]})]

with_role_statements(items) := {"fixture-role": {"session_statements": items}}

test_image_drift_checks_applied_pin_even_when_fallback_family_matches if {
	wrong_pin := object.union(pin, {"image": "ami-bbbbbbbb"})
	deny == {"eu-west-1: node i-example uses image ami-aaaaaaaa (image-example) outside its approved baseline [rule: nodes.unapproved-image]"} with input as base with input.expected.pins as [wrong_pin]
	count(deny) == 0 with input as base
	count(deny) == 0 with input as base with input.expected.pins as [fallback]
}

test_fallback_requires_the_owner_and_name_and_one_known_cluster if {
	count(deny) == 1 with input as base with input.expected.pins as [fallback] with input.expected.owners as {"other-owner": ["image-*"]}
	count(deny) == 1 with input as base with input.expected.pins as [fallback] with input.expected.owners as {"example-owner": ["other-image-*"]}
	count(deny) == 1 with input as base with input.regions as with_node({"clusters": ["fixture-cluster", "unlisted"]})
	count(deny) == 1 with input as base with input.regions as with_node({"clusters": []})
}

test_active_exact_region_exception_suppresses_only_the_image_rule if {
	exact := {"subject": "ami-aaaaaaaa", "region": "eu-west-1"}
	wild := {"subject": "ami-*", "region": "eu-west-1"}
	wrong_region := {"subject": "ami-aaaaaaaa", "region": "us-east-1"}
	count(deny) == 1 with input as base with input.expected.pins as [] with input.expected.exceptions as [wild, wrong_region]
	count(deny) == 0 with input as base with input.expected.pins as [] with input.expected.exceptions as [exact]
	deny == {"eu-west-1: node i-example allows 2 metadata hops [rule: nodes.metadata-hop-limit]"} with input as base with input.expected.pins as [] with input.expected.exceptions as [exact] with input.regions as with_node({"metadata_hops": 2})
}

test_node_age_uses_launch_time_and_strictly_exceeds_window if {
	deny == {"eu-west-1: node i-example was launched at 2025-12-31T23:59:59Z and exceeds 21 days [rule: nodes.too-old]"} with input as base with input.regions as with_node({"launch_time": "2025-12-31T23:59:59Z"})
	count(deny) == 0 with input as base
}

role_statement(effect, capabilities, conditions) := {"effect": effect, "capabilities": capabilities,
	"conditions": conditions, "excludes_resources": false, "resources": ["*"]}

test_session_agent_grants_require_the_control_and_data_channels if {
	a := role_statement("Allow", ["create-control-channel", "open-control-channel"], false)
	b := role_statement("Allow", ["create-data-channel", "open-data-channel"], false)
	deny == {"eu-west-1: node i-example role fixture-role has grants for interactive sessions [rule: nodes.interactive-session-role]"} with input as base with input.roles as with_role_statements([a, b])
	count(deny) == 0 with input as base with input.roles as with_role_statements([a])
}

test_session_start_requires_an_allow_and_no_unconditional_global_deny if {
	grants := role_statement("Allow", ["start-session"], false)
	blocks := role_statement("Deny", ["start-session"], false)
	conditional := role_statement("Deny", ["start-session"], true)
	other := role_statement("Deny", ["create-control-channel"], false)
	deny == {"eu-west-1: node i-example role fixture-role has grants for interactive sessions [rule: nodes.interactive-session-role]"} with input as base with input.roles as with_role_statements([grants, conditional, other])
	count(deny) == 0 with input as base with input.roles as with_role_statements([grants, blocks])
	count(deny) == 0 with input as base with input.roles as with_role_statements([object.union(grants, {"excludes_resources": true})])
	count(deny) == 0 with input as base with input.roles as with_role_statements([blocks])
	count(deny) == 0 with input as base with input.roles as with_role_statements([grants]) with input.regions as with_node({"role": null})
}

test_baseline_does_not_evaluate_other_checks_or_empty_regional_inventories if {
	count(deny) == 0 with input as base with input.check as "unrelated"
	count(deny) == 0 with input as base with input.regions as [object.union(region, {"nodes": []})]
}
