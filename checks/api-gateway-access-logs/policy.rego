package checks.api_gateway_access_logs

import rego.v1

applies if input.check == "api-gateway-access-logs"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

label(gateway) := sprintf("%s/%s/%s", [gateway.region, gateway.name, gateway.stage])

configured(gateway) if {
	gateway.destination != ""
	gateway.destination == gateway.expected.destination
}

required_fields := {"request_id", "caller", "method", "resource", "status", "request_time", "source_ip", "integration_status"}

deny contains msg if {
	applies
	some gateway in input.gateways
	not configured(gateway)
	msg := with_rule("access-logs.not-configured", sprintf("%s: access logs must use %s", [label(gateway), gateway.expected.group]))
}

deny contains msg if {
	applies
	some gateway in input.gateways
	some field in required_fields
	not field in gateway.fields
	msg := with_rule("access-logs.field-missing", sprintf("%s: access log format lacks %s (found %v)", [label(gateway), field, gateway.variables]))
}

deny contains msg if {
	applies
	some gateway in input.gateways
	gateway.expected.authentication == "aws-iam"
	count := sum([interval.missing_caller | some interval in gateway.intervals])
	count > 0
	msg := with_rule("access-logs.unauthenticated-forward", sprintf("%s: %d forwarded requests lacked a recorded caller", [label(gateway), count]))
}

deny contains msg if {
	applies
	some reason in input.incomplete
	msg := with_rule("access-logs.incomplete", reason)
}
