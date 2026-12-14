package checks.leftover_cloud_resources

import rego.v1

region := {"name": "us-east-1", "volumes": [], "addresses": [], "groups": [], "balancers": [], "cluster_tags": []}
base := {"check": "leftover-cloud-resources", "collected_at": "2026-01-03T00:00:00Z",
	"regions": [region], "aliases": [], "cluster_sets": [{"complete": true, "hosted": []}],
	"incomplete": [], "expected": {"grace_hours": 24, "exceptions": []}}
with_region(changes) := object.union(base, {"regions": [object.union(region, changes)]})

test_volume_requires_zero_attachments_available_state_and_age if {
	volume := {"id": "vol-example", "created": "2026-01-01T00:00:00Z", "state": "available", "attachments": 0}
	deny == {"us-east-1: volume vol-example is unattached past the grace period [rule: leftover.unattached-volume]"} with input as with_region({"volumes": [volume]})
	count(deny) == 0 with input as with_region({"volumes": [object.union(volume, {"attachments": 1})]})
	count(deny) == 0 with input as with_region({"volumes": [object.union(volume, {"state": "deleting"})]})
	count(deny) == 0 with input as with_region({"volumes": [object.union(volume, {"created": "2026-01-02T00:00:00Z"})]})
}

test_address_requires_no_association_and_known_age if {
	address := {"id": "eipalloc-example", "created": "2026-01-01T00:00:00Z", "associated": false}
	deny == {"us-east-1: address eipalloc-example is unassociated past the grace period [rule: leftover.unassociated-address]"} with input as with_region({"addresses": [address]})
	count(deny) == 0 with input as with_region({"addresses": [object.union(address, {"associated": true})]})
	count(deny) == 0 with input as with_region({"addresses": [object.union(address, {"created": null})]})
}

test_security_group_rule_requires_non_default_with_no_interfaces if {
	group := {"id": "sg-example", "default": false, "interfaces": 0}
	deny == {"us-east-1: security group sg-example has no network interface [rule: leftover.unused-security-group]"} with input as with_region({"groups": [group]})
	count(deny) == 0 with input as with_region({"groups": [object.union(group, {"interfaces": 1})]})
	count(deny) == 0 with input as with_region({"groups": [object.union(group, {"default": true})]})
}

test_load_balancer_rule_requires_no_targets if {
	balancer := {"id": "balancer-example", "targets": 0}
	deny == {"us-east-1: load balancer balancer-example has no registered target [rule: leftover.idle-load-balancer]"} with input as with_region({"balancers": [balancer]})
	count(deny) == 0 with input as with_region({"balancers": [object.union(balancer, {"targets": 1})]})
}

test_dns_requires_negative_evidence if {
	alias := {"id": "zone/example.test./A", "target": "absent.example.test", "observation": "NXDOMAIN"}
	deny == {"DNS alias zone/example.test./A targets a nonexistent provider name absent.example.test [rule: leftover.dangling-dns]"} with input as base with input.aliases as [alias]
	count(deny) == 0 with input as base with input.aliases as [object.union(alias, {"observation": "INVENTORY"})]
	count(deny) == 0 with input as base with input.aliases as [object.union(alias, {"observation": "UNRESOLVED"})]
}

test_residue_requires_absence_in_complete_inventory if {
	tagged := with_region({"cluster_tags": [{"id": "resource-example", "cluster": "fixture-cluster"}]})
	deny == {"us-east-1: resource resource-example still carries the tag for absent hosted cluster fixture-cluster [rule: leftover.cluster-residue]"} with input as tagged
	count(deny) == 0 with input as tagged with input.cluster_sets as [{"complete": true, "hosted": ["fixture-cluster"]}]
	count(deny) == 0 with input as tagged with input.cluster_sets as [{"complete": false, "hosted": []}]
}

test_incomplete_listing_reasons_survive_other_findings if {
	tagged := with_region({"cluster_tags": [{"id": "resource-example", "cluster": "fixture-cluster"}]})
	result := deny with input as tagged with input.incomplete as ["address age unknown"]
	count(result) == 2
	"address age unknown [rule: leftover.incomplete]" in result
	count(deny) == 0 with input as base
}

test_exception_requires_literal_resource_region_and_unexpired_date if {
	unused := with_region({"groups": [{"id": "sg-example", "default": false, "interfaces": 0}]})
	entry := {"subject": "sg-example", "region": "us-east-1", "expires": "2026-01-04"}
	count(deny) == 0 with input as unused with input.expected.exceptions as [entry]
	count(deny) == 1 with input as unused with input.expected.exceptions as [object.union(entry, {"region": "us-west-2"})]
	count(deny) == 1 with input as unused with input.expected.exceptions as [object.union(entry, {"expires": "2026-01-03"})]
	count(deny) == 1 with input as unused with input.expected.exceptions as [object.union(entry, {"subject": "sg-*"})]
	count(deny) == 0 with input as unused with input.check as "unrelated"
}
