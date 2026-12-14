package checks.data_store_retention

import rego.v1

store := {"store": "example-table", "kind": "dynamodb", "mode": "enabled",
	"retention_days": [14], "latest_recoverable_at": "2026-10-01T04:28:00Z",
	"unknown_retention_count": 0, "no_expiry_count": 0}
objective := {"id": "example-objective", "region": "eu-west-1", "kind": "dynamodb", "store": "example-table",
	"status": "approved", "rpo_minutes": 2, "min_retention_days": 14}
base := {"check": "data-store-retention", "collected_at": "2026-10-01T04:30:00Z",
	"regions": [{"region": "eu-west-1", "stores": [store]}], "expected": {"objectives": [objective]}}

with_store(changes) := object.union(base, {"regions": [{"region": "eu-west-1", "stores": [object.union(store, changes)]}]})
with_objectives(entries) := object.union(base, {"expected": {"objectives": entries}})

test_approved_at_exact_retention_and_freshness_limits if count(deny) == 0 with input as base

test_unlisted_checks_exact_scope_and_identity if {
	unlisted := {"eu-west-1 dynamodb/example-table has no recorded recovery objective [rule: retention.unlisted-store]"}
	deny == unlisted with input as with_objectives([])
	deny == unlisted with input as with_objectives([object.union(objective, {"store": "example-table-copy", "status": "proposed"})])
	deny == unlisted with input as with_objectives([object.union(objective, {"region": "eu-west-2", "status": "proposed"})])
	count(deny) == 0 with input as with_objectives([object.union(objective, {"region": null})])
}

test_proposed_or_ambiguous_is_incomplete if {
	gap := {"eu-west-1 dynamodb/example-table lacks one unambiguous approved recovery objective [rule: retention.incomplete]"}
	deny == gap with input as with_objectives([object.union(objective, {"status": "proposed", "min_retention_days": 30})])
	deny == gap with input as with_objectives([objective, object.union(objective, {"region": null, "id": "all-regions"})])
	count(deny) == 0 with input as with_objectives([objective, object.union(objective, {"status": "proposed", "id": "proposal"})])
}

test_known_short_retention_is_a_violation_even_with_other_missing_facts if {
	changes := {"retention_days": [13], "latest_recoverable_at": null}
	result := deny with input as with_store(changes)
	result == {
		"eu-west-1 dynamodb/example-table: retention of 13 days is below the 14-day minimum [rule: retention.below-objective]",
		"eu-west-1 dynamodb/example-table lacks recoverable point freshness [rule: retention.incomplete]",
	}
}

test_stale_point_or_disabled_recovery_violates_approved_objective if {
	stale := "2026-10-01T04:27:59Z"
	deny == {"eu-west-1 dynamodb/example-table: latest recoverable point 2026-10-01T04:27:59Z exceeds the 2-minute RPO [rule: retention.below-objective]"} with input as with_store({"latest_recoverable_at": stale})
	deny == {"eu-west-1 dynamodb/example-table: the recovery mechanism is disabled [rule: retention.below-objective]"} with input as with_store({"mode": "disabled", "retention_days": [], "latest_recoverable_at": null})
}

test_missing_or_future_timestamps_are_incomplete if {
	result := {"eu-west-1 dynamodb/example-table lacks recoverable point freshness, retention timing [rule: retention.incomplete]"}
	deny == result with input as with_store({"retention_days": [], "latest_recoverable_at": "2026-10-01T04:30:01Z"})
	deny == result with input as with_store({"unknown_retention_count": 1, "latest_recoverable_at": null})
	deny == {"eu-west-1 dynamodb/example-table lacks recovery mechanism status [rule: retention.incomplete]"} with input as with_store({"mode": "unknown"})
	count(deny) == 0 with input as with_store({"retention_days": [], "no_expiry_count": 1})
}

test_empty_inventory_requires_no_matching_approved_objective if {
	empty := [{"region": "eu-west-1", "stores": []}]
	deny == {"approved objective example-objective has no matching live inventory [rule: retention.incomplete]"} with input as base with input.regions as empty
	count(deny) == 0 with input as with_objectives([]) with input.regions as empty
}
