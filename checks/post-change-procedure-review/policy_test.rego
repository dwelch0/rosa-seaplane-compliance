package checks.post_change_procedure_review

import rego.v1

base := {
	"check": "post-change-procedure-review",
	"pull_requests": [{
		"number": 7, "author": "example-author", "merged_at": "2026-10-01T10:00:00Z",
		"changed_paths": ["lifecycle/cleanup/slot.yaml"], "updated_paths": ["lifecycle/cleanup/slot.yaml"],
		"markers": [],
	}],
	"expected": {"procedures": [
		{"path": "lifecycle/*", "runbooks": ["docs/local.md"]},
		{"path": "lifecycle/**", "runbooks": ["docs/cleanup.md", "docs/teardown.md"]},
	]},
}

reviewer := {"author": "example-reviewer", "recorded_at": "2026-10-01T09:00:00Z", "edited_at": null}

with_pull(changes) := object.union(base, {"pull_requests": [object.union(base.pull_requests[0], changes)]})

test_nested_lifecycle_change_needs_a_runbook_update_or_marker if {
	count(deny) == 1 with input as base
	some message in deny with input as base
	endswith(message, "[rule: procedures.not-reviewed]")
	contains(message, "lifecycle/**")
	count(deny) == 0 with input as with_pull({"updated_paths": ["docs/teardown.md"]})
}

test_independent_premerge_marker_counts if {
	count(deny) == 0 with input as with_pull({"markers": [reviewer]})
}

test_author_unattributed_postmerge_and_postmerge_edits_do_not_count if {
	markers := [object.union(reviewer, change) |
		some change in [{"author": "example-author"}, {"author": null},
			{"recorded_at": "2026-10-01T10:00:00Z"}, {"edited_at": "2026-10-01T10:00:00Z"}]
	]
	every marker in markers {
		result := deny with input as with_pull({"markers": [marker]})
		count(result) == 1
		some message in result
		endswith(message, "[rule: procedures.not-reviewed]")
	}
}

test_unrelated_runbook_does_not_cover_multiple_matching_procedures if {
	changes := {"changed_paths": ["lifecycle/cleanup.yaml", "docs/local.md"], "updated_paths": ["docs/local.md"]}
	result := deny with input as with_pull(changes)
	count(result) == 1
	some message in result
	contains(message, "lifecycle/**")
	count(deny) == 0 with input as with_pull(object.union(changes, {"markers": [reviewer]}))
}

test_removed_runbook_does_not_count_and_unrelated_paths_are_ignored if {
	deletion := {"changed_paths": ["lifecycle/cleanup/slot.yaml", "docs/cleanup.md"], "updated_paths": ["lifecycle/cleanup/slot.yaml"]}
	count(deny) == 1 with input as with_pull(deletion)
	count(deny) == 0 with input as with_pull({"changed_paths": ["other/lifecycle/cleanup.yaml"]})
	count(deny) == 0 with input as object.union(base, {"pull_requests": []})
}
