package checks.image_build_validation

import rego.v1

applies if input.check == "image-build-validation"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

subject(pull, pin) := sprintf("PR #%d, %s at %s", [pull.number, pin.key, pin.path])

assessments contains [pull, pin, stage, runs] if {
	some pull in input.pull_requests
	some pin in pull.pins
	pin.before != pin.after
	some expected in input.expected.pins
	expected.path == pin.path
	expected.key == pin.key
	some history in input.build_history
	history.repository == expected.repository
	history.revision == pin.revision
	history.complete
	patterns := {"build": expected.build_context, "artifact policy": expected.contract_context}
	some stage, pattern in patterns
	runs := {r |
		some r in history.runs
		r.producer == expected.build_app
		regex.match(pattern, r.name)
	}
}

before_merge(run, pull) if {
	run.started_at != null
	time.parse_rfc3339_ns(run.started_at) < time.parse_rfc3339_ns(pull.merged_at)
}

any_later(runs, run, pull) if {
	some other in runs
	other.name == run.name
	before_merge(other, pull)
	[other.started_at, other.id] > [run.started_at, run.id]
}

passed_at_merge(run, pull) if {
	run.result == "success"
	run.completed_at != null
	time.parse_rfc3339_ns(run.completed_at) < time.parse_rfc3339_ns(pull.merged_at)
}

deny contains msg if {
	applies
	some [pull, pin, stage, runs] in assessments
	every run in runs {
		run.started_at != null
		not before_merge(run, pull)
	}
	msg := with_rule("builds.missing", sprintf("%s lacks a %s check before merge", [subject(pull, pin), stage]))
}

deny contains msg if {
	applies
	some [pull, pin, stage, runs] in assessments
	some run in runs
	before_merge(run, pull)
	not any_later(runs, run, pull)
	not passed_at_merge(run, pull)
	msg := with_rule("builds.failed", sprintf("%s: %s check %s did not succeed before merge", [subject(pull, pin), stage, run.name]))
}

unchanged_present(pin) if { pin.before != null; pin.before == pin.after }

unresolved contains reason if some reason in input.incomplete

unresolved contains sprintf("%s has no verifiable source revision for the pin", [subject(pull, pin)]) if {
	some pull in input.pull_requests
	some pin in pull.pins
	pin.revision == null
	not unchanged_present(pin)
}

unresolved contains sprintf("%s has an undated %s check", [subject(pull, pin), stage]) if {
	some [pull, pin, stage, runs] in assessments
	some run in runs
	run.started_at == null
}

deny contains msg if {
	applies
	some reason in unresolved
	msg := with_rule("builds.unresolved", reason)
}
