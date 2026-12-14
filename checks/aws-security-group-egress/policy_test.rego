package checks.aws_security_group_egress

import rego.v1

transport := {
	"protocol": "tcp", "from_port": 0, "to_port": 65535, "cidrs": ["0.0.0.0/0"],
	"prefix_lists": [], "referenced_groups": [],
}

base := {
	"check": "aws-security-group-egress", "collected_at": "2026-01-02T00:00:00Z",
	"regions": [{"region": "example-region", "security_groups": [{"id": "sg-sample", "egress": [transport]}]}],
	"expected": {"exceptions": []},
}

result_for_rules(rules, exceptions) := out if {
	evidence := object.union(base, {
		"regions": [{"region": "example-region", "security_groups": [{"id": "sg-sample", "name": "worker", "vpc": "vpc-test", "egress": rules}]}],
		"expected": {"exceptions": exceptions},
	})
	out := deny with input as evidence
}

result(rule, exceptions) := result_for_rules([rule], exceptions)

test_split_ranges_starting_at_one_cover_a_half_internet_cidr if {
	first := object.union(transport, {"from_port": 1, "to_port": 1024})
	second := object.union(transport, {"from_port": 1025, "cidrs": ["128.0.0.0/1"]})
	count(result_for_rules([first, second], [])) == 1
	gap := object.union(second, {"from_port": 1026})
	count(result_for_rules([first, gap], [])) == 0
	other := object.union(second, {"cidrs": ["::/1"]})
	count(result_for_rules([first, other], [])) == 0
}

test_group_denial_lists_both_address_families_once if {
	loose := object.union(transport, {"from_port": 1, "cidrs": ["0.0.0.0/1", "::/1"]})
	found := result(loose, [])
	count(found) == 1
	some msg in found
	contains(msg, "0.0.0.0/1")
	contains(msg, "::/1")
}

test_egress_exception_can_scope_a_name_to_its_vpc if {
	entry := {"id": "example", "subject": "vpc-test/worker", "region": null, "expires": "2026-01-03"}
	count(result(transport, [entry])) == 0
	count(result(transport, [object.union(entry, {"subject": "vpc-other/worker"})])) == 1
}

test_egress_exception_glob_does_not_cross_resource_delimiters if {
	entry := {"id": "example", "subject": "vpc-test/*", "region": null, "expires": "2026-01-03"}
	count(result(transport, [entry])) == 0
	every name in ["other/worker", "other:worker"] {
		point := {"id": "sg-sample", "name": name, "vpc": "vpc-test", "egress": [transport]}
		evidence := object.union(base, {"regions": [{"region": "example-region", "security_groups": [point]}],
			"expected": {"exceptions": [entry]}})
		found := deny with input as evidence
		count(found) == 1
	}
}

test_missing_prefix_list_keeps_known_violation_and_marks_incomplete if {
	reason := "could not resolve prefix list pl-missing in example-region"
	evidence := object.union(base, {"incomplete": [reason]})
	messages := deny with input as evidence
	with_rule("egress.incomplete", reason) in messages
	count(messages) == 2
}

test_all_tcp_ports_to_ipv4_internet_fail if {
	result(transport, []) == {"example-region: security group sg-sample allows unrestricted egress to 0.0.0.0/0 [rule: egress.unrestricted]"}
}

test_all_udp_ports_and_all_protocols_cover_ipv6 if {
	udp := object.union(transport, {"protocol": "udp", "cidrs": ["::/0"]})
	all := object.union(udp, {"protocol": "-1", "from_port": null, "to_port": null})
	every rule in [udp, all] {
		result(rule, []) == {"example-region: security group sg-sample allows unrestricted egress to ::/0 [rule: egress.unrestricted]"}
	}
}

test_limited_ports_and_noninternet_destinations_pass if {
	every restricted in [
		object.union(transport, {"from_port": 2}),
		object.union(transport, {"to_port": 65534}),
		object.union(transport, {"cidrs": ["10.0.0.0/8"]}),
		object.union(transport, {"protocol": "icmp"}),
		object.union(transport, {"cidrs": [], "prefix_lists": ["pl-sample"], "referenced_groups": ["sg-other"]}),
	] {
		count(result(restricted, [])) == 0
	}
}

test_exception_requires_matching_resource_region_and_expiry if {
	entry := {"id": "example", "subject": "sg-samp*", "region": "example-region", "expires": "2026-01-03"}
	count(result(transport, [entry])) == 0
	count(result(transport, [object.union(entry, {"region": null})])) == 0
	every invalid in [
		object.union(entry, {"region": "other-region"}),
		object.union(entry, {"subject": "sg-other"}),
		object.union(entry, {"expires": "2026-01-02"}),
	] {
		result(transport, [invalid]) == {"example-region: security group sg-sample allows unrestricted egress to 0.0.0.0/0 [rule: egress.unrestricted]"}
	}
}
