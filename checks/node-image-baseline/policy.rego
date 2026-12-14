package checks.node_image_baseline

import rego.v1

applies if input.check == "node-image-baseline"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

applied_pin(region, node) := pin if {
	count(node.clusters) == 1
	some pin in input.expected.pins
	pin.region == region.name
	pin.cluster == node.clusters[0]
}

approved_image(region, node) if {
	applied_pin(region, node).image == node.image_id
}

approved_image(region, node) if {
	applied_pin(region, node).image == null
	image := region.images[node.image_id]
	image.owner_alias != null
	some pattern in input.expected.owners[image.owner_alias]
	glob.match(pattern, [":", "/"], image.name)
}

excepted_image(region, node) if {
	some exception in input.expected.exceptions
	exception.subject == node.image_id
	exception.region in {null, region.name}
}

excludes_every_resource(statement) if {
	statement.excludes_resources
	"*" in statement.resources
}
blocked(role, capability) if {
	some statement in input.roles[role].session_statements
	statement.effect == "Deny"
	not statement.conditions
	not statement.excludes_resources
	"*" in statement.resources
	capability in statement.capabilities
}
granted(role, capability) if {
	some statement in input.roles[role].session_statements
	statement.effect == "Allow"
	not excludes_every_resource(statement)
	capability in statement.capabilities
	not blocked(role, capability)
}
interactive_access(role) if granted(role, "start-session")
interactive_access(role) if {
	every capability in {"create-control-channel", "create-data-channel", "open-control-channel", "open-data-channel"} {
		granted(role, capability)
	}
}
deny contains msg if {
	applies
	some region in input.regions
	some node in region.nodes
	not approved_image(region, node)
	not excepted_image(region, node)
	msg := with_rule("nodes.unapproved-image", sprintf("%s: node %s uses image %s (%s) outside its approved baseline", [region.name, node.id, node.image_id, region.images[node.image_id].name]))
}
deny contains msg if {
	applies
	some region in input.regions
	some node in region.nodes
	node.metadata_hops > 1
	msg := with_rule("nodes.metadata-hop-limit", sprintf("%s: node %s allows %d metadata hops", [region.name, node.id, node.metadata_hops]))
}
deny contains msg if {
	applies
	some region in input.regions
	some node in region.nodes
	age := time.parse_rfc3339_ns(input.collected_at) - time.parse_rfc3339_ns(node.launch_time)
	age > input.expected.max_age_days * time.parse_duration_ns("24h")
	msg := with_rule("nodes.too-old", sprintf("%s: node %s was launched at %s and exceeds %d days", [region.name, node.id, node.launch_time, input.expected.max_age_days]))
}
deny contains msg if {
	applies
	some region in input.regions
	some node in region.nodes
	node.role != null
	interactive_access(node.role)
	msg := with_rule("nodes.interactive-session-role", sprintf("%s: node %s role %s has grants for interactive sessions", [region.name, node.id, node.role]))
}
