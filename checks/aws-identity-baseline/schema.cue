import "time"

check: "aws-identity-baseline"
target: #Text
collected_at: time.Time
regions: [#Region, ...#Region]
expected: {exceptions: [...#Exception], provenance: #Provenance}

#Text: string & !=""
#Region: {
	region: #Text
	controls: [#Control, ...#Control]
	unused_access: [...#UnusedAccess]
	out_of_scope_access_findings: int & >=0
}
#UnusedAccess: {
	resource: #Text
	kind: "unused-permission" | "unused-role" | "unused-user-password" | "unused-user-access-key"
}
#Control: {
	id: #Text
	scope: "account" | "resource"
	enabled: bool
	title: #Text
	severity: "INFORMATIONAL" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
	findings: [...#Finding]
}
#Finding: {
	resource: #Text
	status: "PASSED" | "FAILED" | "WARNING" | "NOT_AVAILABLE"
	updated_at: time.Time
}
#Exception: {subject: #Text, region: null | #Text}
#Provenance: {local: true, file: #Text} | {repository: #Text, path: #Text, branch: #Text, revision: #Text, blob: #Text}
