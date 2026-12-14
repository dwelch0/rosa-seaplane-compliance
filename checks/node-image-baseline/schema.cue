import "time"

check:        "node-image-baseline"
target:       #Text
collected_at: time.Time
regions: [#Region, ...#Region]
roles: {[#Text]: #Role}
expected: #Expected

#Text:    string & !=""
#ImageID: string & =~"^ami-([0-9a-f]{8}|[0-9a-f]{17})$"
#Region: {
	name:     #Text
	excluded: int & >=0
	nodes: [...#Node]
	images: {[#ImageID]: #Image}
}
#Node: {
	id: #Text
	clusters: [...#Text]
	tags: {[#Text]: #Text}
	image_id:          #ImageID
	launch_time:       time.Time
	metadata_hops:     int & >=1 & <=64
	metadata_tokens:   "optional" | "required"
	metadata_endpoint: "enabled" | "disabled"
	role:              #Text | null
}
#Image: {name: #Text, owner: #Text, owner_alias: #Text | null, created_at: time.Time}
#Role: {attached: [...#Text], inline: [...#Text], session_statements: [...#Grant]}
#Grant: {
	policy: #Text
	effect: "Allow" | "Deny"
	capabilities: [#Capability, ...#Capability]
	conditions: bool
	resources: [#Text, ...#Text]
	excludes_resources: bool
}
#Capability: "start-session" | "create-control-channel" | "create-data-channel" | "open-control-channel" | "open-data-channel"
#Expected: {
	max_age_days: int & >0
	owners: {[#Text]: [#Text, ...#Text]}
	pins: [...#Pin]
	exceptions: [...#Exception]
	provenance: {exceptions: #Provenance}
}
#Pin: {
	cluster:  #Text
	region:   #Text
	pipeline: #Text
	revision: string & =~"^[0-9a-f]{40}$"
	image:    #ImageID | null
}
#Exception: {id: #Text, subject: #Text, region: #Text | null, expires: #Text}
#Provenance: {local: true, file: #Text} | {repository: #Text, path: #Text, branch: #Text, revision: #Text, blob: #Text}
