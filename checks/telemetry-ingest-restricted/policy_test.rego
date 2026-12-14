package checks.telemetry_ingest_restricted

import rego.v1

writer := "role/reviewed-ingestion"
route := {"path": "/write", "method": "POST", "resource": "api/test-stage/POST/write",
	"authorization": [["identity"]], "uri": "https://sink.example.invalid/api", "integration_path": "/api",
	"integration_type": "http", "tenant_sources": ["'reviewed-tenant'"]}
boundary := {"effect": "deny", "principals": ["*"], "not_principal": false, "actions": ["invoke"],
	"not_action": false, "not_resource": false, "resources": ["api/*/POST/write"],
	"conditions": [{"comparison": "not-equal", "attribute": "identity", "values": [writer]}]}
assignment := {"name": "example-*", "tags": {}, "writers": {"/write": [writer]}}
gateway := {"name": "example-gateway", "api": "example-gateway", "tags": {"Role": "write"}, "routes": [route], "statements": [boundary],
	"expected": {"write_paths": ["/write"], "assignments": [assignment]}}
base := {"check": "telemetry-ingest-restricted", "gateways": [gateway]}

result(changes) := denials if {
	ev := object.union(base, {"gateways": [object.union(gateway, changes)]})
	denials := deny with input as ev
}

has(denials, rule) if {
	some msg in denials
	endswith(msg, sprintf("[rule: %s]", [rule]))
}

test_valid_boundary_and_authenticated_route_pass if {
	count(result({})) == 0
}

test_every_authorization_alternative_requires_identity if {
	open := object.union(route, {"authorization": [["identity"], []]})
	has(result({"routes": [open]}), "telemetry.write-unauthenticated")
	not has(result({}), "telemetry.write-unauthenticated")
}

test_broad_organization_allow_does_not_bind_the_writer if {
	broad := object.union(boundary, {"effect": "allow",
		"conditions": [{"comparison": "stringequals", "attribute": "organization", "values": ["example-org"]}]})
	has(result({"statements": [broad]}), "telemetry.writer-not-bound")
	not has(result({"statements": [broad, boundary]}), "telemetry.writer-not-bound")
}

test_condition_or_resource_that_does_not_cover_all_callers_cannot_prove_bound if {
	limited := object.union(boundary, {"conditions": array.concat(boundary.conditions,
		[{"comparison": "stringequals", "attribute": "account", "values": ["example-account"]}])})
	different := object.union(boundary, {"resources": ["api/*/GET/write"]})
	negated := object.union(boundary, {"resources": ["api/[!a-z]/*"], "not_resource": true})
	has(result({"statements": [limited]}), "telemetry.writer-not-bound")
	has(result({"statements": [different]}), "telemetry.writer-not-bound")
	has(result({"statements": [negated]}), "telemetry.writer-not-bound")
}

test_empty_approval_does_not_approve_an_exclusion if {
	has(result({"expected": {"write_paths": ["/write"], "assignments": []}}), "telemetry.writer-not-bound")
	not has(result({}), "telemetry.writer-not-bound")
}

test_matches_writer_names_and_tags_without_merging_ambiguous_assignments if {
	tagged := object.union(assignment, {"name": "", "tags": {"Role": "write"}})
	other := object.union(assignment, {"name": "another-*"})
	not has(result({"expected": {"write_paths": ["/write"], "assignments": [other, tagged]}}), "telemetry.writer-not-bound")
	has(result({"expected": {"write_paths": ["/write"], "assignments": [assignment, tagged]}}), "telemetry.writer-not-bound")
}

test_client_header_and_unmapped_proxy_are_denied if {
	client := object.union(route, {"tenant_sources": ["method.request.header.X-Scope-OrgID"]})
	proxy := object.union(route, {"tenant_sources": [], "integration_type": "proxy"})
	has(result({"routes": [client]}), "telemetry.tenant-from-client")
	has(result({"routes": [proxy]}), "telemetry.tenant-from-client")
	not has(result({}), "telemetry.tenant-from-client")
}

test_alternate_route_to_the_fixed_writer_integration_path_is_denied if {
	alternate := object.union(route, {"path": "/other", "method": "GET"})
	other := object.union(alternate, {"integration_path": "/read"})
	has(result({"routes": [route, alternate]}), "telemetry.unlisted-route-to-backend")
	not has(result({"routes": [route, other]}), "telemetry.unlisted-route-to-backend")
}

test_client_tenant_sources_include_path_query_and_multivalue_headers if {
	every source in ["method.request.path.tenant", "method.request.querystring.tenant", "method.request.multivalueheader.tenant"] {
		client := object.union(route, {"tenant_sources": [source]})
		has(result({"routes": [client]}), "telemetry.tenant-from-client")
	}
}

test_unlisted_route_requires_a_write_or_variable_path if {
	read := object.union(route, {"path": "/read", "method": "GET", "integration_path": "/read"})
	writer_path := object.union(route, {"integration_path": "/write"})
	not has(result({"routes": [writer_path, read]}), "telemetry.unlisted-route-to-backend")
}

test_alternate_write_and_greedy_paths_produce_one_finding_per_route if {
	writer_path := object.union(route, {"integration_path": "/write"})
	exact := object.union(route, {"path": "/alternate", "method": "GET", "integration_path": "/write"})
	variable := object.union(route, {"path": "/proxy/{proxy+}", "integration_path": "/{proxy}"})
	wrong_method := object.union(route, {"method": "GET", "integration_path": "/read"})
	denials := result({"routes": [writer_path, exact, variable, wrong_method]})
	count([msg | some msg in denials; endswith(msg, "[rule: telemetry.unlisted-route-to-backend]")]) == 3
}

test_policy_resource_wildcard_cannot_cross_slashes_or_colons if {
	policy_match("api/*/POST/write", "api/test-stage/POST/write")
	not policy_match("api/*/POST/write", "api/extra/test-stage/POST/write")
	not policy_match("arn:*:segment", "arn:extra:scope:segment")
}
