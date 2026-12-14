package checks.telemetry_ingest_restricted

import rego.v1

applies if input.check == "telemetry-ingest-restricted"
with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

label(gateway, route) := sprintf("%s %s %s", [gateway.name, route.method, route.path])
write_routes(gateway) := {route |
	some route in gateway.routes
	route.method == "POST"
	route.path in gateway.expected.write_paths
}
authenticated(route) if {
	count(route.authorization) > 0
	every alternative in route.authorization {
		"identity" in alternative
	}
}
scoped_match(pattern, text) if glob.match(pattern, [":", "/"], text)
policy_match(pattern, _) if pattern == "*"
policy_match(pattern, text) if {
	not regex.match(`[\[\]{}\\]`, pattern)
	scoped_match(pattern, text)
}
denied_outside(statement, route) if {
	statement.effect == "deny"
	"*" in statement.principals
	not statement.not_principal
	not statement.not_action
	not statement.not_resource
	some action in statement.actions
	policy_match(action, "invoke")
	some resource in statement.resources
	policy_match(resource, route.resource)
}
exceptions(statement) := set() if count(statement.conditions) == 0
exceptions(statement) := {principal | some principal in condition.values} if {
	count(statement.conditions) == 1
	condition := statement.conditions[0]
	condition.attribute == "identity"
	condition.comparison == "not-equal"
}
matches(assignment, gateway) if {
	assignment.name != ""
	scoped_match(assignment.name, gateway.api)
}
matches(assignment, gateway) if {
	count(assignment.tags) > 0
	every key, value in assignment.tags { gateway.tags[key] == value }
}

writer_bound(gateway, route) if {
	assignments := [assignment | some assignment in gateway.expected.assignments; matches(assignment, gateway)]
	count(assignments) <= 1
	approved := {principal | some assignment in assignments; some principal in assignment.writers[route.path]}
	bounds := {exceptions(statement) | some statement in gateway.statements; denied_outside(statement, route)}
	count(bounds) > 0
	count(intersection(bounds) - approved) == 0
}
client_tenant(route) if {
	some source in route.tenant_sources
	startswith(lower(source), "method.request.")
}
client_tenant(route) if {
	route.integration_type == "proxy"
	count(route.tenant_sources) == 0
}

reaches_write(gateway, route) if route.path in gateway.expected.write_paths
reaches_write(gateway, route) if route.integration_path in gateway.expected.write_paths
reaches_write(_, route) if regex.match(`\{[^{}]+\}`, route.integration_path)
reaches_write(gateway, route) if {
	route.integration_path != ""
	some writer in write_routes(gateway)
	route.integration_path == writer.integration_path
}

deny contains msg if {
	applies
	some gateway in input.gateways
	some route in write_routes(gateway)
	not authenticated(route)
	msg := with_rule("telemetry.write-unauthenticated", label(gateway, route))
}

deny contains msg if {
	applies
	some gateway in input.gateways
	some route in write_routes(gateway)
	not writer_bound(gateway, route)
	msg := with_rule("telemetry.writer-not-bound", label(gateway, route))
}

deny contains msg if {
	applies
	some gateway in input.gateways
	some route in write_routes(gateway)
	client_tenant(route)
	msg := with_rule("telemetry.tenant-from-client", label(gateway, route))
}

deny contains msg if {
	applies
	some gateway in input.gateways
	some route in gateway.routes
	not route in write_routes(gateway)
	reaches_write(gateway, route)
	msg := with_rule("telemetry.unlisted-route-to-backend", sprintf("%s may reach a telemetry write path through %q", [label(gateway, route), route.uri]))
}
