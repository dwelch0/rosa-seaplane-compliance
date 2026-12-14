import "time"

check: "workload-redundancy"
target: #Name
collected_at: time.Time
workloads: [...#Workload]
budgets: [...#Counts]
topology: #Topology
excluded_hosted_objects: int & >=0
incomplete: [...#Name]
expected: {exceptions: [...#Exception], provenance: #Provenance}

#Name: string & !=""
#Counts: {
	namespace: #Name
	name: #Name
	desired: null | (int & >=0)
	current: null | (int & >=0)
}
#Workload: {
	#Counts
	kind: "Deployment" | "StatefulSet"
}
#Topology: {
	series_complete: bool
	nodes: [...#Node]
}
#Node: {name: #Name, zone: null | #Name}
#Exception: {
	id: #Name
	subject: #Name
	expires: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
}
#Provenance: {local: true, file: #Name} | {repository: #Name, path: #Name, branch: #Name, revision: #Name, blob: #Name}
