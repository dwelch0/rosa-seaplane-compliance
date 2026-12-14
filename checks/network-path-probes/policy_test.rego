package checks.network_path_probes

import rego.v1

configured := [{"path": "allowed", "expected": "allow"}, {"path": "denied", "expected": "deny"}]
allow := {"path": "allowed", "samples": 1440, "successes": 1440, "max_gap_seconds": 65, "failures_with_live_peer": 0}
denied := {"path": "denied", "samples": 1440, "successes": 0, "max_gap_seconds": 65, "failures_with_live_control": 1440}
base := {"check": "network-path-probes", "expected": {"paths": configured, "max_gap_seconds": 120},
	"paths": [allow, denied], "unmatched_series": []}

test_expected_connectivity if count(deny) == 0 with input as base

test_denied_path_open_even_when_control_is_unavailable if {
	results := deny with input as base with input.paths as [allow, object.union(denied, {"successes": 1, "failures_with_live_control": 0})]
	some violation in results
	violation == "denied had 1 successful probes on a denied path [rule: probes.denied-path-open]"
	some gap in results
	endswith(gap, "[rule: probes.stale]")
}

test_failed_allowed_path_needs_a_reachable_destination if {
	failing := object.union(allow, {"successes": 1439, "failures_with_live_peer": 1})
	deny == {"allowed failed 1 probes while another path reached the destination [rule: probes.allowed-path-failing]"} with input as base with input.paths as [failing, denied]
	uncorroborated := object.union(failing, {"failures_with_live_peer": 0})
	deny == {"allowed has 1 failed samples without destination health evidence [rule: probes.stale]"} with input as base with input.paths as [uncorroborated, denied]
}

test_missing_or_stale_evidence if {
	count(deny) == 2 with input as base with input.expected.paths as [] with input.paths as []
	deny == {"denied has no matching probe observations [rule: probes.stale]"} with input as base with input.paths as [allow]
	stale := object.union(denied, {"max_gap_seconds": 121})
	deny == {"denied has a gap of 121 seconds in the probe samples [rule: probes.stale]"} with input as base with input.paths as [allow, stale]
	deny == {"out-of-matrix has metrics outside the reviewed path matrix [rule: probes.stale]"} with input as base with input.unmatched_series as ["out-of-matrix"]
}
