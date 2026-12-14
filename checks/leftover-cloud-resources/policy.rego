package checks.leftover_cloud_resources

import rego.v1

applies if input.check == "leftover-cloud-resources"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

excepted(id, region) if {
	some entry in input.expected.exceptions
	entry.subject == id
	entry.region in {null, region}
	substring(input.collected_at, 0, 10) < entry.expires
}

past_grace(created) if {
	created != null
	age := time.parse_rfc3339_ns(input.collected_at) - time.parse_rfc3339_ns(created)
	age > input.expected.grace_hours * time.parse_duration_ns("1h")
}

deny contains msg if {
	applies
	some region in input.regions
	some volume in region.volumes
	volume.state == "available"
	volume.attachments == 0
	past_grace(volume.created)
	not excepted(volume.id, region.name)
	msg := with_rule("leftover.unattached-volume", sprintf("%s: volume %s is unattached past the grace period", [region.name, volume.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some address in region.addresses
	not address.associated
	past_grace(address.created)
	not excepted(address.id, region.name)
	msg := with_rule("leftover.unassociated-address", sprintf("%s: address %s is unassociated past the grace period", [region.name, address.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some group in region.groups
	not group.default
	group.interfaces == 0
	not excepted(group.id, region.name)
	msg := with_rule("leftover.unused-security-group", sprintf("%s: security group %s has no network interface", [region.name, group.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some balancer in region.balancers
	balancer.targets == 0
	not excepted(balancer.id, region.name)
	msg := with_rule("leftover.idle-load-balancer", sprintf("%s: load balancer %s has no registered target", [region.name, balancer.id]))
}

deny contains msg if {
	applies
	some alias in input.aliases
	alias.observation == "NXDOMAIN"
	not excepted(alias.id, null)
	msg := with_rule("leftover.dangling-dns", sprintf("DNS alias %s targets a nonexistent provider name %s", [alias.id, alias.target]))
}

live(identifier) if {
	some set in input.cluster_sets
	identifier in set.hosted
}

deny contains msg if {
	applies
	every set in input.cluster_sets {set.complete}
	some region in input.regions
	some tag in region.cluster_tags
	not live(tag.cluster)
	not excepted(tag.id, region.name)
	msg := with_rule("leftover.cluster-residue", sprintf("%s: resource %s still carries the tag for absent hosted cluster %s", [region.name, tag.id, tag.cluster]))
}

deny contains with_rule("leftover.incomplete", reason) if {
	applies
	some reason in input.incomplete
}
