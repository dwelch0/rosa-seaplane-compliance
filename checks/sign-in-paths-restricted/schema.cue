import "time"

check: "sign-in-paths-restricted"
target: #Name
collected_at: time.Time
regions: [#Name, ...#Name]
providers: [...#Provider]
listeners: [...#Listener]
expected: {providers: [...#ProviderApproval], issuers: [...#Issuer], provenance: #Provenance}

#Name: string & !=""
#Provider: {
	protocol: "saml" | "oidc"
	name: #Name
	issuer: #Name
	client_ids: [...#Name]
}
#ProviderApproval: {
	#Provider
	region: #Name | null
}
#Listener: {
	balancer: #Name
	region: #Name
	protocol: "HTTP" | "HTTPS"
	port: int & >0 & <=65535
	rules: [...#Rule]
}
#Rule: {
	name: #Name
	actions: [...#Action]
}
#Action: {
	type: "authenticate"
	issuer: #Name
	unauthenticated: "authenticate" | "allow" | "deny"
} | {
	type: "forward" | "redirect" | "fixed-response" | "other"
	issuer: null
	unauthenticated: null
}
#Issuer: {issuer: #Name, region: null | #Name}
#Provenance: {local: true, file: #Name} | {repository: #Name, path: #Name, branch: #Name, revision: #Name, blob: #Name}
