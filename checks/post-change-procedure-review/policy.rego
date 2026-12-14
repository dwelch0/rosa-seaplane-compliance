package checks.post_change_procedure_review

import rego.v1

applies if input.check == "post-change-procedure-review"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

touches(pull, procedure) if {
	some path in pull.changed_paths
	glob.match(procedure.path, ["/"], path)
}

updated_runbook(pull, procedure) if {
	some path in procedure.runbooks
	path in pull.updated_paths
}

before_edit(marker, _) if marker.edited_at == null

before_edit(marker, merge) if {
	marker.edited_at != null
	time.parse_rfc3339_ns(marker.edited_at) < merge
}

independent_review(pull) if {
	some marker in pull.markers
	marker.author != null
	marker.author != pull.author
	merge := time.parse_rfc3339_ns(pull.merged_at)
	time.parse_rfc3339_ns(marker.recorded_at) < merge
	before_edit(marker, merge)
}

deny contains msg if {
	applies
	some pull in input.pull_requests
	some procedure in input.expected.procedures
	touches(pull, procedure)
	not updated_runbook(pull, procedure)
	not independent_review(pull)
	msg := with_rule("procedures.not-reviewed", sprintf("PR #%d changed %s without updating %s or recording a non-author procedure review", [
		pull.number, procedure.path, concat(", ", procedure.runbooks),
	]))
}
