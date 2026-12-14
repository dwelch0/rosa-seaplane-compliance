package checks.changes_deployed

import rego.v1

applied := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
merge_sha := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
success := {"status": "succeeded", "started": "2026-09-30T01:00:00Z", "sha": applied}
merge := {"sha": merge_sha, "number": 1, "merged_at": "2026-10-01T02:00:00Z", "contained": true,
	"files": ["deploy/main.tf"], "matches_trigger": true}
base := {
	"check": "changes-deployed",
	"target": "example",
	"region": "eu-central-1",
	"collected_at": "2026-10-01T05:00:00Z",
	"latest": {"status": "succeeded", "started": success.started},
	"successful": success,
	"merges": [merge],
	"expected": {"lag_minutes": 120},
}

rules(overrides) := result if {
	denials := deny with input as object.union(base, overrides)
	result := {id |
		some denial in denials
		id := regex.find_all_string_submatch_n(`\[rule: ([^\]]+)\]$`, denial, 1)[0][1]
	}
}

test_only_overdue_uncontained_merges_fail if {
	missing := object.union(merge, {"contained": false})
	on_boundary := object.union(missing, {"merged_at": "2026-10-01T03:00:00Z"})
	rules({}) == set()
	rules({"merges": [missing]}) == {"deployment.not-deployed"}
	rules({"merges": [on_boundary]}) == set()
}

test_overdue_changes_outside_the_push_trigger_do_not_fail if {
	missing := object.union(merge, {"contained": false, "matches_trigger": true})
	out_of_scope := object.union(missing, {"matches_trigger": false})
	rules({"merges": [missing]}) == {"deployment.not-deployed"}
	rules({"merges": [out_of_scope]}) == set()
}

test_quiet_day_can_use_revision_deployed_before_window if {
	rules({"merges": []}) == set()
}

test_earlier_success_cannot_recover_newer_failure_of_same_revision if {
	failed := {"status": "failed", "started": "2026-09-30T01:00:00.500Z"}
	old_failure := object.union(failed, {"started": "2026-09-29T01:00:00Z"})
	stopped := object.union(failed, {"status": "stopped"})
	rules({"latest": failed}) == {"deployment.latest-failed"}
	rules({"latest": stopped}) == {"deployment.latest-failed"}
	rules({"latest": old_failure}) == set()
}

test_latest_failed_or_stopped_remains_a_finding_without_any_success if {
	failed := {"status": "failed", "started": "2026-10-01T04:30:00Z"}
	stopped := object.union(failed, {"status": "stopped"})
	running := object.union(failed, {"status": "in-progress"})
	rules({"latest": failed, "successful": null}) == {"deployment.latest-failed", "deployment.no-applied-record"}
	rules({"latest": stopped, "successful": null}) == {"deployment.latest-failed", "deployment.no-applied-record"}
	rules({"latest": running, "successful": null}) == {"deployment.no-applied-record"}
}

test_stuck_requires_an_overdue_running_execution if {
	running := {"status": "in-progress", "started": "2026-10-01T02:59:59Z"}
	on_boundary := object.union(running, {"started": "2026-10-01T03:00:00Z"})
	rules({"latest": running}) == {"deployment.stuck"}
	rules({"latest": on_boundary}) == set()
}

test_missing_applied_revision_leaves_deployment_incomplete if {
	no_receipt := object.union(success, {"sha": null})
	unverified := object.union(merge, {"contained": null})
	rules({"successful": no_receipt, "merges": [unverified]}) == {"deployment.no-applied-record"}
	rules({"successful": null, "latest": null, "merges": []}) == {"deployment.no-applied-record"}
	rules({}) == set()
}
