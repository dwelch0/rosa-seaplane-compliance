package checks.aws_public_entry_points

import rego.v1

rate := {"action": "Block", "aggregation": "IP", "limit": 500, "scoped": false}
listener := {"name": "HTTPS:443", "protocol": "HTTPS", "tls_policy": "ELBSecurityPolicy-TLS-1-2-2017-01",
	"rules": [{"name": "default", "actions": ["authenticate-oidc", "forward"]}], "routes": [],
	"waf": true, "rate_rules": [rate]}
alb := {"type": "alb", "name": "frontend-blue", "region": "example-region", "tags": {"service": "frontend"},
	"default_endpoint": false, "units": [listener]}
approval := {"id": "ui-entry", "type": "alb", "region": null, "name": "", "match_tags": {"service": "frontend"},
	"authentication": "oidc", "rate_limit": "required", "waf": "required", "tls_policy": "tls",
	"default_endpoint": "forbidden", "transport": "terminate"}
base := {"check": "aws-public-entry-points", "entry_points": [alb], "expected": {"entry_points": [approval]}}

messages(points, approvals) := found if {
	found := deny with input as object.union(base, {"entry_points": points, "expected": {"entry_points": approvals}})
}
rules(points, approvals) := {id |
	some message in messages(points, approvals)
	id := regex.find_all_string_submatch_n(`\[rule: (.*)\]$`, message, 1)[0][1]
}

point_with(unit) := object.union(alb, {"units": [unit]})

test_tag_matching_alb_passes if { rules([alb], [approval]) == set() }

test_unregistered_non_rest_entry_points_are_violations if {
	cdn := object.union(alb, {"type": "cloudfront", "region": "global"})
	rules([alb, cdn], [approval]) == {"entry-points.unapproved"}
	rules([alb], []) == {"entry-points.unapproved"}
}

test_required_waf_absence_is_a_violation if {
	unprotected := point_with(object.union(listener, {"waf": false, "rate_rules": []}))
	exempt := object.union(approval, {"rate_limit": "exempt"})
	rules([unprotected], [exempt]) == {"entry-points.waf-missing"}
	rules([alb], [exempt]) == set()
}

test_forward_must_follow_authentication if {
	list := [{"name": "default", "actions": ["forward", "authenticate-oidc"]}]
	reversed := point_with(object.union(listener, {"rules": list}))
	rules([reversed], [approval]) == {"entry-points.auth-missing"}
	some msg in messages([reversed], [approval])
	contains(msg, "HTTPS:443")
	contains(msg, "expected OIDC")
	contains(msg, "observed")
}

test_count_and_scoped_waf_rules_do_not_show_endpoint_wide_rate_control if {
	every ineffective in [object.union(rate, {"action": "Count"}), object.union(rate, {"scoped": true})] {
		rules([point_with(object.union(listener, {"rate_rules": [ineffective]}))], [approval]) == {"entry-points.rate-limit-missing"}
	}
	every action in ["Allow", "Group"] {
		bypass := object.union(rate, {"action": action})
		rules([point_with(object.union(listener, {"rate_rules": [bypass, rate]}))], [approval]) == {"entry-points.rate-limit-missing"}
	}
	rules([alb], [approval]) == set()
}

test_every_cloudfront_cache_behavior_and_its_certificate_require_tls if {
	cache := object.union(listener, {"protocol": "redirect-to-https", "tls_policy": "TLSv1.2_2021"})
	cdn := object.union(alb, {"type": "cloudfront", "region": "global", "units": [cache]})
	listed := object.union(approval, {"type": "cloudfront", "authentication": "none"})
	rules([cdn], [listed]) == set()
	every drift in [{"protocol": "allow-all"}, {"tls_policy": "TLSv1"}] {
		rules([object.union(cdn, {"units": [cache, object.union(cache, drift)]})], [listed]) == {"entry-points.tls-policy"}
	}
}

test_name_globs_use_the_reviewed_resource_scope if {
	listed := object.union(object.remove(approval, ["match_tags"]), {"name": "frontend-*", "match_tags": {}, "region": "example-region"})
	rules([alb], [listed]) == set()
	rules([], [listed]) == {"entry-points.listed-not-found"}
	other := object.union(alb, {"region": "another-region"})
	rules([other], [listed]) == {"entry-points.unapproved", "entry-points.listed-not-found"}
}

test_name_glob_does_not_cross_resource_delimiters if {
	listed := object.union(object.remove(approval, ["match_tags"]), {"name": "frontend-*", "match_tags": {}})
	rules([alb], [listed]) == set()
	every name in ["frontend-team/path", "frontend-team:external"] {
		other := object.union(alb, {"name": name})
		rules([other], [listed]) == {"entry-points.unapproved", "entry-points.listed-not-found"}
	}
}

route := {"name": "GET /", "method": "GET", "authorization": [["aws-iam"]], "rate": 10, "burst": 20}
stage := object.union(listener, {"name": "prod-stage", "protocol": "stage", "tls_policy": null, "routes": [route], "rules": [], "rate_rules": []})
api := object.union(alb, {"type": "apigateway-http", "units": [stage]})
api_approval := object.union(approval, {"type": "apigateway-http", "authentication": "aws-iam"})

test_default_endpoint_can_be_forbidden_independently if {
	rules([object.union(api, {"default_endpoint": true})], [api_approval]) == {"entry-points.default-endpoint"}
	rules([api], [api_approval]) == set()
}

test_stage_throttling_and_all_authorization_alternatives if {
	drift := object.union(route, {"authorization": [["aws-iam"], []], "rate": null})
	points := [object.union(api, {"units": [object.union(stage, {"routes": [drift]})]})]
	rules(points, [api_approval]) == {"entry-points.auth-missing", "entry-points.rate-limit-missing"}
	rules([api], [api_approval]) == set()
}

test_options_can_omit_authentication if {
	options := object.union(route, {"method": "OPTIONS", "authorization": [[]]})
	points := [object.union(api, {"units": [object.union(stage, {"routes": [options, route]})]})]
	rules(points, [api_approval]) == set()
}

test_domain_tls_and_gateway_waf_are_independent if {
	unit := object.union(listener, {"protocol": "TLS", "tls_policy": "TLS_1_2", "waf": false})
	domain := object.union(alb, {"type": "apigateway-domain", "units": [unit]})
	listed := object.union(approval, {"type": domain.type, "tls_policy": "TLS_1_2", "authentication": "none"})
	unprotected := object.union(api, {"units": [object.union(stage, {"waf": false})]})
	rules([domain, api], [listed, api_approval]) == set()
	rules([domain, unprotected], [listed, api_approval]) == {"entry-points.waf-missing"}
	drift := object.union(domain, {"units": [object.union(unit, {"tls_policy": "TLS_1_0"})]})
	rules([drift], [listed]) == {"entry-points.tls-policy"}
}

test_declared_authentication_fails_on_unsupported_entry_point_types if {
	every kind, authentication in {"alb": "aws-iam", "nlb": "oidc", "cloudfront": "oidc", "apigateway-domain": "aws-iam"} {
		point := object.union(alb, {"type": kind})
		listed := object.union(approval, {"type": kind, "authentication": authentication})
		"entry-points.auth-missing" in rules([point], [listed])
	}
}

test_legacy_tls_does_not_meet_the_minimum_and_fips_does if {
	legacy := point_with(object.union(listener, {"tls_policy": "ELBSecurityPolicy-2016-08"}))
	fips := point_with(object.union(listener, {"tls_policy": "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"}))
	rules([legacy], [approval]) == {"entry-points.tls-policy"}
	rules([fips], [approval]) == set()
	newest := point_with(object.union(listener, {"tls_policy": "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07"}))
	rules([newest], [approval]) == set()
	foreign := point_with(object.union(listener, {"tls_policy": "TLSv1.2_2021"}))
	rules([foreign], [approval]) == {"entry-points.tls-policy"}
	exact := object.union(approval, {"tls_policy": "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"})
	rules([fips], [exact]) == set()
}

test_nlb_tcp_passthrough_does_not_exempt_terminating_listeners if {
	tcp := object.union(listener, {"name": "TCP:443", "protocol": "TCP", "tls_policy": null})
	secure := object.union(listener, {"name": "TLS:8443", "protocol": "TLS"})
	nlb := object.union(alb, {"type": "nlb", "units": [tcp, secure]})
	listed := object.union(approval, {"type": "nlb", "authentication": "none", "transport": "passthrough"})
	rules([nlb], [listed]) == set()
	legacy := object.union(nlb, {"units": [tcp, object.union(secure, {"tls_policy": "ELBSecurityPolicy-2016-08"})]})
	rules([legacy], [listed]) == {"entry-points.tls-policy"}
}
