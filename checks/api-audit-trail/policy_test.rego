package checks.api_audit_trail

import rego.v1

gateway := {"time": "2026-10-01T00:00:00.100Z", "method": "DELETE", "caller": "example-caller"}
app := object.union(gateway, {"time": "2026-09-30T23:59:59.999999999Z", "status": 403})
pair := {"gateway": [gateway], "application": [app]}
base := {"check": "api-audit-trail", "requests": {"gateway-id": pair},
	"expected": {"correlation_seconds": 120}, "application": {"complete": true}, "incomplete": []}

test_matching_record_before_midnight_is_covered if count(deny) == 0 with input as base

test_quiet_configured_day_passes if count(deny) == 0 with input as base with input.requests as {}

test_forwarded_request_missing_completion if {
	actual := deny with input as base with input.requests["gateway-id"].application as []
	count(actual) == 1
	some denial in actual
	endswith(denial, "[rule: audit-trail.missing]")
}

test_wrong_caller_or_time_is_a_mismatch if {
	every update in [{"caller": "other-caller"}, {"time": "2026-10-01T00:02:00.100000001Z"}, {"method": "GET"}] {
		conflict := object.union(app, update)
		actual := deny with input as base with input.requests["gateway-id"].application as [conflict]
		count(actual) == 1
		some denial in actual
		endswith(denial, "[rule: audit-trail.mismatch]")
	}
}

test_duplicates_do_not_count_as_unique_evidence if {
	actual := deny with input as base with input.requests["gateway-id"].application as [app, app]
	count(actual) == 1
	some denial in actual
	endswith(denial, "[rule: audit-trail.mismatch]")
	count(deny) == 1 with input as base with input.requests["gateway-id"].gateway as [gateway, gateway]
}

test_partial_application_read_is_incomplete if {
	result := deny with input as base with input.requests["gateway-id"].application as [] with input.application.complete as false with input.incomplete as ["truncated"]
	result == {"truncated [rule: audit-trail.incomplete]"}
}
