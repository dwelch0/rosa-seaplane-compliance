import "time"

check: "aws-public-entry-points"
target: #Name
collected_at: time.Time
shield_subscription: "ACTIVE" | "INACTIVE"
entry_points: [...#EntryPoint]
expected: {entry_points: [...#Approval], provenance: #Provenance}

#Name: string & !=""
#Tags: [string]: string
#RateRule: {
	action: #Name
	aggregation: string
	limit: null | (int & >0)
	scoped: bool
}
#EntryPoint: {
	type: "apigateway-rest" | "apigateway-http" | "apigateway-websocket" | "apigateway-domain" | "alb" | "nlb" | "gwlb" | "elb" | "cloudfront"
	name: #Name
	region: #Name
	tags: #Tags
	default_endpoint: bool
	units: [...#Unit]
	shield_protected: bool
}
#Unit: {
	name: #Name
	protocol: #Name
	tls_policy: null | #Name
	waf: bool
	rate_rules: [...#RateRule]
	routes: [...#Route]
	rules: [...{name: #Name, actions: [...#Name]}]
}
#Route: {
	name: #Name
	method: #Name
	authorization: [...[...("aws-iam" | "oidc" | "other")]]
	rate: null | number
	burst: null | number
}
#Approval: {
	id: #Name
	region: null | #Name
	type: #Name
	name: string
	match_tags: #Tags
	authentication: "aws-iam" | "oidc" | "none"
	rate_limit: "required" | "exempt"
	waf: "required" | "optional"
	tls_policy: #Name
	default_endpoint: "allowed" | "forbidden"
	transport: "terminate" | "passthrough"
}
#Provenance: {local: true, file: #Name} | {repository: #Name, path: #Name, branch: #Name, revision: #Name, blob: #Name}
