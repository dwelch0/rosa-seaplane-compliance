import "time"

check: "aws-best-practices"
target: #Text
collected_at: time.Time
regions: [#Region, ...#Region]
expected: {fail_severities: [#Severity, ...#Severity], exceptions: [...#Exception], provenance: #Provenance}

#Text: string & !=""
#Severity: "INFORMATIONAL" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
#Region: {
	region: #Text
	findings: [...#Finding]
	severity_counts: {[#Severity]: int & >=0}
	outside_standard: int & >=0
}
#Finding: {control: #Text, title: #Text, resource: #Text, severity: #Severity}
#Exception: {subject: #Text, region: null | #Text}
#Provenance: {local: true, file: #Text} | {repository: #Text, path: #Text, branch: #Text, revision: #Text, blob: #Text}
