package checks.workload_redundancy

import rego.v1

base := {
	"check": "workload-redundancy",
	"target": "example",
	"collected_at": "2026-04-20T05:30:00Z",
	"workloads": [{"kind": "Deployment", "namespace": "platform", "name": "worker", "desired": 2, "current": 2}],
	"budgets": [{"namespace": "platform", "name": "worker", "desired": 2, "current": 2}],
	"topology": {"series_complete": true, "nodes": [{"name": "node-a", "zone": "zone-a"}, {"name": "node-b", "zone": "zone-b"}]},
	"incomplete": [],
	"expected": {"exceptions": []},
}

test_healthy_snapshot_passes if {
	results := deny with input as base
	count(results) == 0
}

test_single_replica if {
	doc := object.union(base, {"workloads": [object.union(base.workloads[0], {"current": 1})]})
	results := deny with input as doc
	count(results) == 1
	some item in results
	endswith(item, "[rule: redundancy.single-replica]")
}

test_scoped_singleton_exception if {
	doc := object.union(base, {
		"workloads": [object.union(base.workloads[0], {"current": 1})],
		"expected": {"exceptions": [{"subject": "Deployment/platform/worker", "expires": "2026-05-01"}]},
	})
	results := deny with input as doc
	count(results) == 0
}

test_expired_or_cross_scope_exceptions_do_not_apply if {
	doc := object.union(base, {
		"workloads": [object.union(base.workloads[0], {"current": 1})],
		"expected": {"exceptions": [
			{"subject": "Deployment/platform/worker", "expires": "2026-04-20"},
			{"subject": "Deployment/*", "expires": "2026-05-01"},
		]},
	})
	results := deny with input as doc
	count(results) == 1
}

test_disruption_budget_below_desired if {
	doc := object.union(base, {"budgets": [object.union(base.budgets[0], {"current": 1})]})
	results := deny with input as doc
	count(results) == 1
	some item in results
	endswith(item, "[rule: redundancy.pdb-unhealthy]")
}

test_single_zone if {
	doc := object.union(base, {"topology": {"series_complete": true,
		"nodes": [{"name": "node-a", "zone": "zone-a"}, {"name": "node-b", "zone": "zone-a"}],
	}})
	results := deny with input as doc
	count(results) == 1
	some item in results
	endswith(item, "[rule: redundancy.single-zone]")
}

test_missing_zone_reports_coverage if {
	doc := object.union(base, {
		"topology": {"series_complete": true, "nodes": [{"name": "node-a", "zone": "zone-a"}, {"name": "node-b", "zone": null}]},
		"incomplete": ["node zone missing"],
	})
	results := deny with input as doc
	results == {"node zone missing [rule: redundancy.incomplete]"}
}

test_partial_node_inventory_reports_only_coverage if {
	doc := object.union(base, {
		"topology": {"series_complete": false, "nodes": [{"name": "node-a", "zone": "zone-a"}]},
		"incomplete": ["node inventory is partial"],
	})
	results := deny with input as doc
	results == {"node inventory is partial [rule: redundancy.incomplete]"}
}
