check:        "merges-approved"
target:       string & !=""
collected_at: #Time
covers_date:  string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"

branch: string & !=""
direct_pushes: [...#SHA]
pull_requests: [...#Pull]
required_contexts: [...string & !=""]
incomplete: [...string & !=""]
expected: #Expected

#Time: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?Z$"
#SHA:  string & =~"^[0-9a-f]{40}$"
#Expected: {
	automation: {
		exemption_approved: bool
		bots: [...string & !=""]
		known_bots: [...string & !=""]
	}
	labeler: string & !=""
}
#Pull: {
	number:    int & >0
	author:    string & !=""
	head:      #SHA
	merged_by: string
	merged_at: #Time
	reviews: [...#Review]
	approvals_complete: bool
	label_approval:     #LabelApproval
	statuses: [...#Status]
	statuses_readable: bool
}
#Review: {
	reviewer:   string & !=""
	state:      "approved" | "changes_requested" | "dismissed"
	commit:     #SHA | null
	human:      bool
	could_push: bool
}
#LabelApproval: {
	reviewers: [...string & !=""]
	review_labeler:   string
	approval_labeler: string
}
#Status: {
	context: string & !=""
	state:   "success" | "error" | "failure" | "pending" | "neutral" | "cancelled" | "timed_out" |
		"action_required" | "skipped" | "stale" | "startup_failure"
}
