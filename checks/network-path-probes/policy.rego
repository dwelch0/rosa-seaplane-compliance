package checks.network_path_probes

import rego.v1

applies if input.check == "network-path-probes"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

observed(path) := row if {
	some row in input.paths
	row.path == path
}

deny contains msg if {
	applies
	some path in input.expected.paths
	path.expected == "deny"
	row := observed(path.path)
	row.successes > 0
	msg := with_rule("probes.denied-path-open", sprintf("%s had %d successful probes on a denied path", [path.path, row.successes]))
}

deny contains msg if {
	applies
	some path in input.expected.paths
	path.expected == "allow"
	row := observed(path.path)
	row.failures_with_live_peer > 0
	msg := with_rule("probes.allowed-path-failing", sprintf("%s failed %d probes while another path reached the destination", [path.path, row.failures_with_live_peer]))
}

deny contains msg if {
	applies
	some expectation in {"allow", "deny"}
	not expected_direction(expectation)
	msg := with_rule("probes.stale", sprintf("No reviewed %s probe paths are configured", [expectation]))
}

expected_direction(expectation) if {
	some path in input.expected.paths
	path.expected == expectation
}

deny contains msg if {
	applies
	some path in input.unmatched_series
	msg := with_rule("probes.stale", sprintf("%s has metrics outside the reviewed path matrix", [path]))
}

deny contains msg if {
	applies
	some path in input.expected.paths
	not observed(path.path)
	msg := with_rule("probes.stale", sprintf("%s has no matching probe observations", [path.path]))
}

deny contains msg if {
	applies
	some path in input.expected.paths
	row := observed(path.path)
	row.max_gap_seconds > input.expected.max_gap_seconds
	msg := with_rule("probes.stale", sprintf("%s has a gap of %v seconds in the probe samples", [path.path, row.max_gap_seconds]))
}

deny contains msg if {
	applies
	some path in input.expected.paths
	path.expected == "deny"
	row := observed(path.path)
	missing := row.samples - row.successes - row.failures_with_live_control
	missing > 0
	msg := with_rule("probes.stale", sprintf("%s has %d denied samples without a successful control probe", [path.path, missing]))
}

deny contains msg if {
	applies
	some path in input.expected.paths
	path.expected == "allow"
	row := observed(path.path)
	missing := row.samples - row.successes - row.failures_with_live_peer
	missing > 0
	msg := with_rule("probes.stale", sprintf("%s has %d failed samples without destination health evidence", [path.path, missing]))
}
