import clock "time"

check:        "privileged-role-assumptions"
target:       string & !=""
collected_at: clock.Time
covers_date:  string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
regions: [#Text, ...#Text]
roles: [#Text]: {arn: #Text, policy_ids: [...#Text]}
policies: [#Text]: [...#Statement]
assumptions: [...#Session]
expected: #Expected
incomplete: [...string]

#Text: string & !=""
#Statement: {
	effect: "Allow" | "Deny"
	actions: [...#Text]
	action_count: int & >0
	not_action: bool
	resources: [...#Text]
	not_resource: bool
	conditional: bool
}
#Session: {
	role:             string
	caller:           #Text
	caller_type:      string
	source_identity:  null | string
	duration_seconds: null | (int & >0)
	time:             clock.Time
	region:           string
	event_id:         string
}
#Expected: {
	approved: [...#Approval]
	threshold_seconds: int & >0
	provenance:        #Provenance
}
#Approval: {
	role:   string
	region: null | string
	callers: [...string]
	session_limit_seconds: int & >0
}
#Provenance: {local: true, file: string} | {
	repository: string
	path:       string
	branch:     string
	revision:   string
	blob:       string
}
