package checks.apps_healthy

import rego.v1

applies if input.check == "apps-healthy"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

application(app) := sprintf("%s: application %q in project %q", [input.target, app.name, app.project])

deny contains msg if {
	applies
	some app in input.applications
	unhealthy := app.samples - app.good_samples
	unhealthy > input.expected.unhealthy_minutes
	msg := with_rule("apps.unhealthy", sprintf("%s was unhealthy or unsynchronized for %d sampled minutes", [application(app), unhealthy]))
}

deny contains msg if {
	applies
	count(input.applications) == 0
	msg := with_rule("apps.coverage", sprintf("%s: no application samples in the UTC day", [input.target]))
}

deny contains msg if {
	applies
	some app in input.applications
	app.samples < input.expected.minimum_samples
	msg := with_rule("apps.coverage", sprintf("%s reported %d of %d expected samples", [application(app), app.samples, input.expected.minutes]))
}

deny contains msg if {
	applies
	some app in input.applications
	false in app.autosync
	msg := with_rule("apps.autosync-off", sprintf("%s has disabled auto-sync", [application(app)]))
}
