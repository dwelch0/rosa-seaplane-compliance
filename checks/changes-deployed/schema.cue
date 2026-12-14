import "time"

check:        "changes-deployed"
target:       string & !=""
collected_at: time.Time
covers_date:  string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"

region: string & !=""
latest: null | #Execution
successful: null | #Successful
merges: [...#Merge]
expected: {lag_minutes: int & >0}

#SHA: string & =~"^[0-9a-f]{40}$"
#Execution: {
	status: "succeeded" | "failed" | "in-progress" | "stopped" | "stopping" | "cancelled" | "superseded"
	started: time.Time
}
#Successful: {
	status: "succeeded"
	started: time.Time
	sha: #SHA | null
}
#Merge: {
	sha: #SHA
	number: int & >0
	merged_at: time.Time
	files: [...(string & !="")]
	matches_trigger: bool
	contained: bool | null
}
