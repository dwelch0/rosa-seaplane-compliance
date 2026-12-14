check: "eks-cluster-configuration"
target: #Name
collected_at: #Timestamp
cluster: #Cluster
authentication_mode: "API" | "API_AND_CONFIG_MAP" | "CONFIG_MAP"
access_policies: [...#AccessPolicy]
insights: [...#Insight]
expected: #Expected

#Name: string & !=""
#Timestamp: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
#Cluster: {name: #Name, account: #Name, region: #Name}
#AccessPolicy: {
	principal: #Name
	policy_arn: #Name
	scope: #Scope
}
#Scope: {type: "cluster", namespaces: []} | {type: "namespace", namespaces: [#Name, ...#Name]}
#Insight: {
	id: #Name
	name: #Name
	category: "UPGRADE_READINESS" | "MISCONFIGURATION" | "ROLLBACK_READINESS"
	status: "PASSING" | "WARNING" | "ERROR" | "UNKNOWN"
	refreshed_at: #Timestamp | null
	transitioned_at: #Timestamp | null
	if status != "UNKNOWN" {
		refreshed_at: #Timestamp
		transitioned_at: #Timestamp
	}
}
#Expected: {
	cluster_admins: [...#Name]
	warning_days: int & >0
	refresh_hours: int & >0
	provenance: #Provenance
}
#Provenance: {local: true, file: #Name} | {
	repository: #Name
	path: #Name
	branch: #Name
	revision: #Name
	blob: #Name
}
