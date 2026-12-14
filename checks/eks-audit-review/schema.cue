check: "eks-audit-review"
target: #Name
collected_at: #Timestamp
covers_date: #Date
cluster: #Cluster
coverage: #Coverage
groups: [...#Group]
samples: [...#Sample]
expected: #Expected
incomplete: [...#Name]

#Cluster: {name: #Name, account: #Name, region: #Name}
#Coverage: {hours: [...#Hour]}
#Expected: {automation: [...#Automation], exceptions: [...#Exception], provenance: {
	"cluster-automation": #Provenance
	exceptions: #Provenance
}}

#Name: string & !=""
#Timestamp: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
#Date: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
#Hour: {start: #Timestamp, events: int & >0}
#Group: {
	actor: #Name
	impersonated_user: string
	node_authenticated: bool
	category: "interactive" | "rbac" | "write" | "anonymous" | "legacy-token"
	count: int & >0
	first: #Timestamp
	last: #Timestamp
}
#Sample: {
	audit_id: #Name
	time: #Timestamp
	actor: #Name
	verb: string
	resource: string
	namespace: string
	name: string
}
#Automation: {
	id: #Name
	actor: #Name
	class: "control-plane" | "eks-managed" | "service-account" | "node" | "operator-tool" | "automation"
	node_authenticated: bool
	may_change_rbac: bool
}
#Exception: {
	id: #Name
	subject: #Name
	starts: #Date | null
	expires: #Date
}
#Provenance: {local: true, file: #Name} | {
	repository: #Name
	path: #Name
	branch: #Name
	revision: #Name
	blob: #Name
}
