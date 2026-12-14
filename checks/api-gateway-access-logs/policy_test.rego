package checks.api_gateway_access_logs

import rego.v1

counts := {"index": 0, "records": 100, "forwarded": 99,
	"missing_caller": 0, "forbidden": 1, "throttled": 0, "server_errors": 0}
gateway := {"name": "example-gateway", "region": "us-west-2", "stage": "test-stage", "destination": "example-destination",
	"fields": sort(required_fields), "variables": ["$context.requestId"], "intervals": [counts],
	"expected": {"destination": "example-destination", "group": "/example/access", "authentication": "aws-iam"}}
base := {"check": "api-gateway-access-logs", "gateways": [gateway], "incomplete": []}

result(changes) := denials if {
	ev := object.union(base, {"gateways": [object.union(gateway, changes)]})
	denials := deny with input as ev
}

has(denials, rule) if {
	some msg in denials
	endswith(msg, sprintf("[rule: %s]", [rule]))
}

test_destination_matches_exact_group if {
	has(result({"destination": "different"}), "access-logs.not-configured")
	has(result({"destination": ""}), "access-logs.not-configured")
	not has(result({}), "access-logs.not-configured")
}

test_fields_require_integration_status if {
	fields := sort(required_fields - {"integration_status"})
	has(result({"fields": fields}), "access-logs.field-missing")
	not has(result({}), "access-logs.field-missing")
}

test_previous_request_count_deficits_do_not_change_verdict if {
	legacy := object.union(counts, {"requests": 100, "records": 1, "forwarded": 0})
	intervals := [object.union(legacy, {"index": index}) | some index in [0, 1, 2]]
	ev := object.union(base, {
		"gateways": [object.union(gateway, {"intervals": intervals, "logs_complete": true})],
		"expected": {"gap_minutes": 15, "coverage_ratio": 0.98},
	})
	denials := deny with input as ev
	count(denials) == 0
}

test_missing_field_reports_found_context_variables if {
	fields := sort(required_fields - {"integration_status"})
	some msg in result({"fields": fields, "variables": ["$context.requestId", "$context.extra"]})
	endswith(msg, "[rule: access-logs.field-missing]")
	contains(msg, "$context.requestId")
	contains(msg, "$context.extra")
}

test_missing_caller_only_fails_when_expected_authentication_uses_aws_identity if {
	unidentified := object.union(counts, {"missing_caller": 1})
	has(result({"intervals": [unidentified]}), "access-logs.unauthenticated-forward")
	open := object.union(gateway.expected, {"authentication": "none"})
	not has(result({"intervals": [unidentified], "expected": open}), "access-logs.unauthenticated-forward")
}

test_capped_logs_remain_incomplete if {
	ev := object.union(base, {"gateways": [object.union(gateway, {"intervals": []})],
		"incomplete": ["log query was capped"]})
	denials := deny with input as ev
	has(denials, "access-logs.incomplete")
	not has(result({}), "access-logs.incomplete")
}
