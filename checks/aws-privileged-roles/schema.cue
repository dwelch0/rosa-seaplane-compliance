import "time"

check:        "aws-privileged-roles"
target:       string & !=""
collected_at: time.Time
policies: [string]: [...#Statement]
principals: [...(#User | #Role)]
skipped_service_role_policies: int & >=0
expected: #Expected

#Expected: {
	approved: [...#Approval]
	threshold_seconds: int & >0
	trust_exceptions: [...string]
	provenance: {"privileged-access": #Provenance, exceptions: #Provenance}
}

#Statement: {
	effect: "Allow" | "Deny"
	actions: [...string]
	action_count: int & >0
	not_action: bool
	resources: [...string]
	not_resource: bool
	conditional:  bool
}
#User: {
	type: "user"
	name: string
	policy_ids: [...string]
}
#Role: {
	type: "role"
	name: string
	policy_ids: [...string]
	trust: [...#Trust]
	max_session_seconds: int & >0
}
#Trust: {
	effect:      "Allow" | "Deny"
	conditional: bool
	principals: {aws: [...string], service: [...string], federated: [...string]}
}
#Approval: {
	role: string
	region: null | string
	trusted_principals: [...string]
}
#Provenance: {local: true, file: string} | {
	repository: string
	path:       string
	branch:     string
	revision:   string
	blob:       string
}
