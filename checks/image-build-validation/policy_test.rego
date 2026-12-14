package checks.image_build_validation

import rego.v1

build_run := {
	"id": 1, "name": "Build / service", "producer": "example-builder",
	"started_at": "2026-10-01T09:00:00Z", "completed_at": "2026-10-01T09:10:00Z", "result": "success",
}
contract_run := object.union(build_run, {"id": 2, "name": "Artifact policy / service"})
base := {
	"check": "image-build-validation", "incomplete": [],
	"pull_requests": [{"number": 7, "merged_at": "2026-10-01T10:00:00Z", "pins": [{
		"path": "config/values.yaml", "key": "service.image", "before": "old", "after": "next", "revision": "next",
	}]}],
	"expected": {"pins": [{
		"path": "config/values.yaml", "key": "service.image", "repository": "example/service",
		"build_app": "example-builder", "build_context": "^Build / service$", "contract_context": "^Artifact policy / service$",
	}]},
	"build_history": [{"repository": "example/service", "revision": "next", "complete": true,
		"runs": [build_run, contract_run]}],
}

reasons(evidence) := result if {
	messages := deny with input as evidence
	result := [message | some message in messages]
}

with_runs(runs) := object.union(base, {
	"build_history": [object.union(base.build_history[0], {"runs": runs})],
})

with_pin(changes) := object.union(base, {
	"pull_requests": [object.union(base.pull_requests[0], {
		"pins": [object.union(base.pull_requests[0].pins[0], changes)],
	})],
})

test_missing_expected_publisher_or_context if {
	lookalike := object.union(contract_run, {"producer": "other-app"})
	messages := reasons(with_runs([build_run, lookalike]))
	count(messages) == 1
	endswith(messages[0], "[rule: builds.missing]")
	contains(messages[0], "artifact policy")
	count(reasons(base)) == 0
}

test_required_run_on_other_revision_cannot_supply_a_status if {
	evidence := object.union(base, {"build_history": [
		object.union(base.build_history[0], {"runs": [build_run]}),
		object.union(base.build_history[0], {"revision": "other"}),
	]})
	messages := reasons(evidence)
	count(messages) == 1
	endswith(messages[0], "[rule: builds.missing]")
}

test_postmerge_rerun_does_not_hide_failure if {
	failed := object.union(contract_run, {"result": "failure"})
	postmerge := object.union(contract_run, {"id": 3, "started_at": "2026-10-01T10:30:00Z",
		"completed_at": "2026-10-01T10:35:00Z"})
	messages := reasons(with_runs([build_run, failed, postmerge]))
	count(messages) == 1
	endswith(messages[0], "[rule: builds.failed]")
	premerge := object.union(postmerge, {"started_at": "2026-10-01T09:30:00Z", "completed_at": "2026-10-01T09:35:00Z"})
	count(reasons(with_runs([build_run, failed, premerge]))) == 0
}

test_neutral_and_not_finished_before_merge_do_not_pass if {
	every bad in [{"result": "neutral"}, {"completed_at": "2026-10-01T10:10:00Z"}] {
		messages := reasons(with_runs([build_run, object.union(contract_run, bad)]))
		count(messages) == 1
		endswith(messages[0], "[rule: builds.failed]")
	}
}

test_opaque_and_undated_checks_are_unresolved if {
	opaque := reasons(with_pin({"revision": null}))
	count(opaque) == 1
	endswith(opaque[0], "[rule: builds.unresolved]")
	undated := reasons(with_runs([build_run, object.union(contract_run, {"started_at": null})]))
	count(undated) == 1
	endswith(undated[0], "[rule: builds.unresolved]")
	count(reasons(with_pin({"before": "old", "after": "old", "revision": null}))) == 0
}

test_partial_source_does_not_report_absence if {
	evidence := object.union(base, {
		"build_history": [object.union(base.build_history[0], {"complete": false, "runs": []})],
		"incomplete": ["build history reached the page limit"],
	})
	messages := reasons(evidence)
	count(messages) == 1
	endswith(messages[0], "[rule: builds.unresolved]")
}

test_other_checks_are_ignored if {
	count(reasons(object.union(base, {"check": "other"}))) == 0
}
