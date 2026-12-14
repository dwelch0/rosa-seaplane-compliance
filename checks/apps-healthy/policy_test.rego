package checks.apps_healthy

import rego.v1

app := {"name": "example", "project": "", "samples": 1440, "good_samples": 1410, "autosync": [true]}
base := {"check": "apps-healthy", "target": "example-cluster", "applications": [app],
         "expected": {"minutes": 1440, "minimum_samples": 1296, "unhealthy_minutes": 30}}

rules(applications) := result if {
	denials := deny with input as object.union(base, {"applications": applications})
	result := {id |
		some denial in denials
		id := regex.find_all_string_submatch_n(`\[rule: ([^\]]+)\]$`, denial, 1)[0][1]
	}
}

test_one_good_minute_does_not_hide_unhealthy_minutes if {
	rules([app]) == set()
	at_limit := object.union(app, {"samples": 1296, "good_samples": 1266})
	one_good := object.union(app, {"good_samples": 1})
	one_of_31 := object.union(one_good, {"samples": 31})
	rules([at_limit]) == set()
	rules([one_good]) == {"apps.unhealthy"}
	rules([one_of_31]) == {"apps.coverage"}
}

test_insufficient_samples_report_coverage_and_keep_known_unhealthy_minutes if {
	partially_seen := object.union(app, {"samples": 1000, "good_samples": 960})
	coverage_boundary := object.union(app, {"samples": 1296, "good_samples": 1296})
	rules([partially_seen]) == {"apps.coverage", "apps.unhealthy"}
	rules([coverage_boundary]) == set()
}

test_empty_cluster_is_incomplete if {
	rules([]) == {"apps.coverage"}
	rules([app]) == set()
}

test_only_observed_disabled_auto_sync_fails if {
	disabled := object.union(app, {"autosync": [false, true]})
	missing := object.union(app, {"autosync": []})
	rules([disabled]) == {"apps.autosync-off"}
	rules([app]) == set()
	rules([missing]) == set()
}
