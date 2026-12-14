package checks.boundary_scope_complete

import rego.v1

applies if input.check == "boundary-scope-complete"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

clusters := {{"name": name, "region": region.name} |
	some region in input.regions
	some name in region.clusters
}

pipelines := {{"name": name, "region": region.name} |
	some region in input.regions
	some name in region.pipelines
}

deny contains msg if {
	applies
	some name in input.opted_in_regions
	not name in input.expected.regions
	msg := with_rule("boundary.region-undeclared", sprintf("%s: opted-in region %s is undeclared", [input.target, name]))
}

deny contains msg if {
	applies
	some cluster in clusters
	not cluster in input.expected.clusters
	msg := with_rule("boundary.cluster-undeclared", sprintf("%s (%s): cluster %s is undeclared", [input.target, cluster.region, cluster.name]))
}

deny contains msg if {
	applies
	some cluster in input.expected.clusters
	not cluster in clusters
	msg := with_rule("boundary.cluster-missing", sprintf("%s (%s): declared cluster %s was not found", [input.target, cluster.region, cluster.name]))
}

deny contains msg if {
	applies
	some pipeline in pipelines
	not pipeline in input.expected.pipelines
	msg := with_rule("boundary.pipeline-undeclared", sprintf("%s (%s): pipeline %s is undeclared", [input.target, pipeline.region, pipeline.name]))
}

deny contains msg if {
	applies
	some pipeline in input.expected.pipelines
	not pipeline in pipelines
	msg := with_rule("boundary.pipeline-missing", sprintf("%s (%s): declared pipeline %s was not found", [input.target, pipeline.region, pipeline.name]))
}

deny contains msg if {
	applies
	some name in input.accounts
	not name in input.expected.accounts
	msg := with_rule("boundary.account-undeclared", sprintf("%s: snapshot account %s is outside declared scope", [input.target, name]))
}
