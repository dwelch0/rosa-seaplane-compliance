package checks.dependency_updates

import rego.v1

base := {
	"check": "dependency-updates",
	"branch": "main",
	"revision": "example-revision",
	"manifests": [{"ecosystem": "gomod", "path": "go.mod"}],
	"configured_updaters": [{"name": "dependabot", "ecosystems": ["gomod"]}],
	"open_updates": [{"number": 1, "author": "example-bot", "created_at": "2026-02-02T09:00:00Z", "open_weekdays": 2}],
	"expected": {"updater_bots": ["example-bot"], "max_weekdays": 2},
}

rules(evidence) := result if {
	denials := deny with input as evidence
	result := {id |
		some denial in denials
		id := regex.find_all_string_submatch_n(`\[rule: ([^\]]+)\]$`, denial, 1)[0][1]
	}
}

test_manifests_require_updater_configuration if {
	rules(base) == set()
	unconfigured := object.union(base, {"configured_updaters": []})
	rules(unconfigured) == {"dependency-updates.unmonitored"}
	rules(object.union(unconfigured, {"manifests": []})) == set()
}

test_only_recognized_updates_older_than_limit_are_overdue if {
	rules(base) == set()
	old := [object.union(base.open_updates[0], {"open_weekdays": 3})]
	rules(object.union(base, {"open_updates": old})) == {"dependency-updates.overdue"}
	other := [object.union(old[0], {"author": "example-human"})]
	rules(object.union(base, {"open_updates": other})) == set()
}

test_configured_updater_can_leave_an_ecosystem_uncovered if {
	manifest := {"ecosystem": "pip", "path": "requirements.txt"}
	updater := {"name": "renovate", "ecosystems": ["gomod"]}
	evidence := object.union(base, {"manifests": [manifest], "configured_updaters": [updater]})
	denials := deny with input as evidence
	some msg in denials
	contains(msg, "pip")
	contains(msg, "requirements.txt")
	covered := object.union(updater, {"ecosystems": ["gomod", "pip"]})
	rules(object.union(evidence, {"configured_updaters": [covered]})) == set()
}

test_overdue_updates_are_counted_once_with_the_oldest_pull_request if {
	updates := [
		{"number": 2, "author": "example-bot", "open_weekdays": 3, "created_at": "2026-02-02T09:00:00Z"},
		{"number": 7, "author": "example-bot", "open_weekdays": 3, "created_at": "2026-02-02T08:00:00Z"},
		{"number": 1, "author": "example-bot", "open_weekdays": 2, "created_at": "2026-02-03T08:00:00Z"},
	]
	denials := deny with input as object.union(base, {"open_updates": updates})
	count(denials) == 1
	some msg in denials
	contains(msg, "2 dependency updates")
	contains(msg, "oldest is PR #7")
}
