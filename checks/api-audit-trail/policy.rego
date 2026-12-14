package checks.api_audit_trail

import rego.v1

applies if input.check == "api-audit-trail"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

within_window(attempt, completion) if {
	delta := time.parse_rfc3339_ns(attempt.time) - time.parse_rfc3339_ns(completion.time)
	abs(delta) <= input.expected.correlation_seconds * 1000000000
}

corroborated(attempt, completion) if {
	attempt.method == completion.method
	attempt.caller == completion.caller
	within_window(attempt, completion)
}

deny contains msg if {
	applies
	some id, pair in input.requests
	input.application.complete
	count(pair.gateway) == 1
	count(pair.application) == 0
	msg := with_rule("audit-trail.missing", sprintf("Forwarded request %s (%s at %s) has no application completion", [id, pair.gateway[0].method, pair.gateway[0].time]))
}

deny contains msg if {
	applies
	some id, pair in input.requests
	count(pair.gateway) == 1
	count(pair.application) == 1
	not corroborated(pair.gateway[0], pair.application[0])
	msg := with_rule("audit-trail.mismatch", sprintf("Request %s (%s at %s) has application completion %s at %s outside its caller, operation method or time scope", [
		id, pair.gateway[0].method, pair.gateway[0].time, pair.application[0].method, pair.application[0].time,
	]))
}

deny contains msg if {
	applies
	some id, pair in input.requests
	count(pair.gateway) > 1
	msg := with_rule("audit-trail.mismatch", sprintf("Request %s appears %d times in gateway attempts", [id, count(pair.gateway)]))
}

deny contains msg if {
	applies
	some id, pair in input.requests
	count(pair.application) > 1
	msg := with_rule("audit-trail.mismatch", sprintf("Request %s appears %d times in application completions", [id, count(pair.application)]))
}

deny contains with_rule("audit-trail.incomplete", reason) if {
	applies
	some reason in input.incomplete
}
