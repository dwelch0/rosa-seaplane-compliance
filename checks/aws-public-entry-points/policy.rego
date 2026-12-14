package checks.aws_public_entry_points

import rego.v1

applies if input.check == "aws-public-entry-points"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

selector(entry, point) if glob.match(entry.name, [":", "/"], point.name)
selector(entry, point) if {
	count(entry.match_tags) > 0
	every key, value in entry.match_tags { point.tags[key] == value }
}

matches(entry, point) if { entry.type == point.type; entry.region in {null, point.region}; selector(entry, point) }
approved(point) if { some entry in input.expected.entry_points; matches(entry, point) }
found(entry) if { some point in input.entry_points; matches(entry, point) }
pairs := {[p, e] | some p in input.entry_points; some e in input.expected.entry_points; matches(e, p)}
label(point) := sprintf("%s %s in %s", [point.type, point.name, point.region])
unit_label(point, unit) := sprintf("%s, %s", [label(point), unit.name])

auth_supported(point, _) if gateway(point)
auth_supported(point, "oidc") if point.type == "alb"
gateway(point) if point.type in {"apigateway-rest", "apigateway-http"}

route_issues(unit, expected) := {detail |
	some route in unit.routes
	route.method != "OPTIONS"
	some option in route.authorization
	not expected in option
	detail := sprintf("%s expected %s, observed %v", [route.name, expected, route.authorization])
}
listener_issues(unit, expected) := {detail |
	expected == "oidc"
	some rule in unit.rules
	some index, action in rule.actions
	action == "forward"
	not authenticates_before(rule.actions, index)
	detail := sprintf("rule %s expected OIDC before forward, observed %v", [rule.name, rule.actions])
}
authenticates_before(actions, index) if {
	some action in array.slice(actions, 0, index)
	action in {"authenticate-oidc", "authenticate-cognito", "jwt-validation"}
}

waf_bypass(rules, index) if { some rule in array.slice(rules, 0, index); rule.action in {"Allow", "Group"} }
rate_configured(unit) if {
	some index, rule in unit.rate_rules
	rule.action == "Block"
	rule.aggregation == "IP"
	rule.limit > 0
	not rule.scoped
	not waf_bypass(unit.rate_rules, index)
}
rate_configured(unit) if { count(unit.routes) > 0; every route in unit.routes { route.rate > 0; route.burst > 0 } }

# Suffixes from the ELB catalog whose supported protocols are TLS 1.2 or newer.
elb_tls_suffixes := {
	"FS-1-2-2019-08", "FS-1-2-Res-2019-08", "FS-1-2-Res-2020-10", "TLS-1-2-2017-01", "TLS-1-2-Ext-2018-06", "TLS13-1-2-2021-06",
	"TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07", "TLS13-1-2-Ext0-FIPS-2023-04", "TLS13-1-2-Ext0-FIPS-PQ-2025-09",
	"TLS13-1-2-Ext0-RFC9151-FIPS-2023-07", "TLS13-1-2-Ext1-2021-06", "TLS13-1-2-Ext1-FIPS-2023-04", "TLS13-1-2-Ext1-FIPS-PQ-2025-09",
	"TLS13-1-2-Ext1-PQ-2025-09", "TLS13-1-2-Ext2-2021-06", "TLS13-1-2-Ext2-FIPS-2023-04", "TLS13-1-2-Ext2-FIPS-PQ-2025-09",
	"TLS13-1-2-Ext2-PQ-2025-09", "TLS13-1-2-FIPS-2023-04", "TLS13-1-2-FIPS-PQ-2025-09", "TLS13-1-2-PQ-2025-09",
	"TLS13-1-2-RFC9151-FIPS-2023-07", "TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07", "TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07",
	"TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07", "TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07", "TLS13-1-2-Res-2021-06",
	"TLS13-1-2-Res-FIPS-2023-04", "TLS13-1-2-Res-FIPS-PQ-2025-09", "TLS13-1-2-Res-PQ-2025-09", "TLS13-1-3-2021-06",
	"TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07", "TLS13-1-3-FIPS-2023-04", "TLS13-1-3-FIPS-PQ-2025-09", "TLS13-1-3-PQ-2025-09",
	"TLS13-1-3-RFC9151-FIPS-2023-07",
}
tls_matches(observed, expected, _) if { expected != "tls"; observed == expected }
tls_matches("TLS_1_2", "tls", "apigateway-domain") if true
tls_matches(observed, "tls", "cloudfront") if observed in {"TLSv1.2_2018", "TLSv1.2_2019", "TLSv1.2_2021", "TLSv1.2_2025", "TLSv1.3_2025"}
tls_matches(observed, "tls", kind) if {
	kind in {"alb", "nlb"}
	startswith(observed, "ELBSecurityPolicy-")
	trim_prefix(observed, "ELBSecurityPolicy-") in elb_tls_suffixes
}

tls_ok(unit, entry) if {
	unit.protocol in {"HTTPS", "TLS", "https-only", "redirect-to-https"}
	tls_matches(unit.tls_policy, entry.tls_policy, entry.type)
}
tls_ok(unit, entry) if { entry.transport == "passthrough"; entry.type == "nlb"; unit.protocol == "TCP" }
tls_ok(unit, entry) if { entry.type == "alb"; unit.protocol == "HTTP"; every rule in unit.rules { not "forward" in rule.actions } }
tls_checked_elsewhere(point, entry) if { gateway(point); entry.tls_policy == "tls" }

deny contains with_rule("entry-points.auth-missing", msg) if {
	applies
	some [p, e] in pairs
	e.authentication != "none"
	not auth_supported(p, e.authentication)
	msg := sprintf("%s: expected %s authentication, which this type cannot supply", [label(p), e.authentication])
}
deny contains with_rule("entry-points.auth-missing", sprintf("%s: %s", [unit_label(p, u), issue])) if {
	applies; some [p, e] in pairs; e.authentication != "none"; auth_supported(p, e.authentication)
	some u in p.units; some issue in route_issues(u, e.authentication) | listener_issues(u, e.authentication)
}
deny contains with_rule("entry-points.waf-missing", sprintf("%s: expected a WAF association, observed none", [unit_label(p, u)])) if {
	applies; some [p, e] in pairs; p.type != "apigateway-domain"; e.waf == "required"; some u in p.units; not u.waf
}
deny contains with_rule("entry-points.rate-limit-missing", sprintf("%s: expected throttling or a blocking IP rate rule, observed neither", [unit_label(p, u)])) if {
	applies; some [p, e] in pairs; p.type != "apigateway-domain"; e.rate_limit == "required"; some u in p.units; not rate_configured(u)
}
deny contains with_rule("entry-points.tls-policy", msg) if {
	applies; some [p, e] in pairs; not tls_checked_elsewhere(p, e); some u in p.units; not tls_ok(u, e)
	msg := sprintf("%s: expected TLS policy %s, observed protocol %s and policy %v", [unit_label(p, u), e.tls_policy, u.protocol, u.tls_policy])
}
deny contains with_rule("entry-points.default-endpoint", sprintf("%s: expected the default endpoint disabled, observed enabled", [label(p)])) if {
	applies; some [p, e] in pairs; e.default_endpoint == "forbidden"; p.default_endpoint
}
deny contains with_rule("entry-points.unapproved", label(p)) if { applies; some p in input.entry_points; not approved(p) }
deny contains with_rule("entry-points.listed-not-found", e.id) if { applies; some e in input.expected.entry_points; not found(e) }
