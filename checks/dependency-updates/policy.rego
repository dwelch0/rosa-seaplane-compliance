package checks.dependency_updates

import rego.v1

applies if input.check == "dependency-updates"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

monitored(ecosystem) if {
	some updater in input.configured_updaters
	ecosystem in updater.ecosystems
}

deny contains msg if {
	applies
	some manifest in input.manifests
	not monitored(manifest.ecosystem)
	msg := with_rule("dependency-updates.unmonitored", sprintf("Branch %s at %s contains %s dependencies (%s) with no configured updater coverage", [input.branch, input.revision, manifest.ecosystem, manifest.path]))
}

overdue := sort([[update.created_at, update.number, update.open_weekdays] |
	some update in input.open_updates
	update.author in input.expected.updater_bots
	update.open_weekdays > input.expected.max_weekdays
])

deny contains msg if {
	applies
	count(overdue) > 0
	oldest := overdue[0]
	msg := with_rule("dependency-updates.overdue", sprintf("%v dependency updates exceeded the %v-weekday target. The oldest is PR #%v, open for %v weekdays", [count(overdue), input.expected.max_weekdays, oldest[1], oldest[2]]))
}
