import "time"

check: "aws-threat-detection"
target: #Text
collected_at: time.Time
regions: [#Region, ...#Region]
expected: {exceptions: [...#Exception], provenance: #Provenance}

#Text: string & !=""
#Region: {region: #Text, controls: [#Control, ...#Control]}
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
