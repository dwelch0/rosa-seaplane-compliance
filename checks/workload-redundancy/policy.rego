package checks.workload_redundancy

import rego.v1

applies if input.check == "workload-redundancy"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

subject(workload) := sprintf("%s/%s/%s", [workload.kind, workload.namespace, workload.name])

excepted(workload) if {
	some entry in input.expected.exceptions
	substring(input.collected_at, 0, 10) < entry.expires
	glob.match(entry.subject, [":", "/"], subject(workload))
}

deny contains msg if {
	applies
	some workload in input.workloads
	workload.current != null
	workload.current < 2
	not excepted(workload)
	msg := with_rule("redundancy.single-replica", sprintf("%s has %d available replicas (desired %v)", [subject(workload), workload.current, workload.desired]))
}

deny contains msg if {
	applies
	some budget in input.budgets
	budget.current != null
	budget.desired != null
	budget.current < budget.desired
	msg := with_rule("redundancy.pdb-unhealthy", sprintf("%s/%s has %d healthy pods and needs %d", [budget.namespace, budget.name, budget.current, budget.desired]))
}

deny contains msg if {
	applies
	input.topology.series_complete
	count(input.topology.nodes) > 0
	every node in input.topology.nodes { node.zone != null }
	zones := {node.zone | some node in input.topology.nodes}
	count(zones) < 2
	msg := with_rule("redundancy.single-zone", sprintf("%s has nodes in only one zone: %s", [input.target, concat(", ", zones)]))
}

deny contains with_rule("redundancy.incomplete", reason) if {
	applies
	some reason in input.incomplete
}
