import "time"

check: "telemetry-ingest-restricted"
target: string & !=""
collected_at: time.Time
gateways: [#Gateway]
expected: {provenance: #Provenance}

#Gateway: {
	name: string & !=""
	api: string & !=""
	tags: [string]: string
	routes: [...#Route]
	statements: [...#Statement]
	expected: {
		write_paths: [string & !="", ...string & !=""]
		assignments: [...#Assignment]
	}
}

#Assignment: {name: string, tags: [string]: string, writers: [string]: [...string & !=""]}

#Route: {
	path: string & !=""
	method: "POST" | "GET" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "TRACE"
	resource: string & !=""
	authorization: [...[...("identity" | "other")]]
	uri: string
	integration_path: string
	integration_type: string
	tenant_sources: [...string]
}

#Statement: {
	effect: "allow" | "deny"
	principals: [...string]
	not_principal: bool
	actions: [...string]
	not_action: bool
	resources: [...string]
	not_resource: bool
	conditions: [...#Condition]
}

#Condition: {
	comparison: string & !=""
	attribute: string & !=""
	values: [...string]
}

#Provenance: {local: true, file: string} | {
	repository: string
	branch: string
	revision: string
	path: string
	blob: string
}
