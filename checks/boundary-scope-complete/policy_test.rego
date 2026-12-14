package checks.boundary_scope_complete

import rego.v1

home := "eu-central-1"
elsewhere := "eu-west-1"
location(name) := {"name": name, "region": home}
inventory := {"name": home, "clusters": ["example-cluster"], "pipelines": ["example-pipeline"]}

base := {
	"check": "boundary-scope-complete",
	"target": "example",
	"opted_in_regions": [home],
	"regions": [inventory],
	"accounts": ["example"],
	"expected": {
		"regions": [home, elsewhere],
		"clusters": [location("example-cluster")],
		"pipelines": [location("example-pipeline")],
		"accounts": ["example"],
	},
}

rules(overrides) := result if {
	denials := deny with input as object.union(base, overrides)
	result := {id |
		some denial in denials
		id := regex.find_all_string_submatch_n(`\[rule: ([^\]]+)\]$`, denial, 1)[0][1]
	}
}

test_only_undeclared_explicit_region_opt_in_is_denied if {
	rules({}) == set()
	rules({"opted_in_regions": [home, "eu-south-1"]}) == {"boundary.region-undeclared"}
}

test_cluster_location_must_match_declaration if {
	rules({}) == set()
	wrong := {"name": elsewhere, "clusters": ["example-cluster"], "pipelines": []}
	home_pipelines := object.union(inventory, {"clusters": []})
	rules({"regions": [home_pipelines, wrong]}) == {"boundary.cluster-undeclared", "boundary.cluster-missing"}
}

test_pipeline_location_must_match_declaration if {
	rules({}) == set()
	wrong := {"name": elsewhere, "clusters": [], "pipelines": ["example-pipeline"]}
	home_clusters := object.union(inventory, {"pipelines": []})
	rules({"regions": [home_clusters, wrong]}) == {"boundary.pipeline-undeclared", "boundary.pipeline-missing"}
}

test_missing_declared_region_keeps_missing_resource_findings if {
	empty := {"name": elsewhere, "clusters": [], "pipelines": []}
	rules({"regions": [empty]}) == {"boundary.cluster-missing", "boundary.pipeline-missing"}
	rules({}) == set()
}

test_discovered_snapshot_account_must_be_declared if {
	rules({}) == set()
	rules({"accounts": ["example", "unexpected"]}) == {"boundary.account-undeclared"}
}
