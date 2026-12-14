package checks.aws_security_group_egress

import rego.v1

applies if input.check == "aws-security-group-egress"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

reaches(rule, cidr) if {
	some destination in rule.cidrs
	net.cidr_contains(destination, cidr)
}

ranges(group, protocol, cidr) := {[rule.from_port, rule.to_port] |
	some rule in group.egress
	rule.protocol == protocol
	reaches(rule, cidr)
}

covered(ports, port) if {
	some [start, end] in ports
	start <= port
	port <= end
}

gap(ports) if not covered(ports, 1)

# Once port 1 is covered, any later gap begins immediately after a range ends.
gap(ports) if {
	some [_, end] in ports
	next := end + 1
	next >= 1
	next <= 65535
	not covered(ports, next)
}

unrestricted(group, cidr) if {
	some rule in group.egress
	rule.protocol == "-1"
	reaches(rule, cidr)
}

unrestricted(group, cidr) if {
	some protocol in {"tcp", "udp"}
	not gap(ranges(group, protocol, cidr))
}

excepted(group, region) if {
	some entry in input.expected.exceptions
	entry.region in {null, region}
	substring(input.collected_at, 0, 10) < entry.expires
	some subject in {group.id, sprintf("%s/%s", [group.vpc, group.name])}
	glob.match(entry.subject, [":", "/"], subject)
}

deny contains msg if {
	applies
	some region in input.regions
	some group in region.security_groups
	not excepted(group, region.region)
	cidrs := {cidr |
		some rule in group.egress
		some cidr in rule.cidrs
		to_number(split(cidr, "/")[1]) <= 1
		unrestricted(group, cidr)
	}
	count(cidrs) > 0
	msg := with_rule("egress.unrestricted", sprintf("%s: security group %s allows unrestricted egress to %s", [region.region, group.id, concat(", ", sort(cidrs))]))
}

deny contains with_rule("egress.incomplete", reason) if {
	applies
	some reason in input.incomplete
}
