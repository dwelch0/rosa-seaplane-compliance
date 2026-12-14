check:        "github-branch-protection"
target:       string & !=""
collected_at: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
branch:       string & !=""

protected: bool
required_contexts: [...string & !=""]
force_push_allowed: bool
applies_to_admins:  bool
bypass_actors: [...#Actor]
review_gate: #ReviewGate
expected: #Expected

#Actor: {
	ruleset: int & >0
	type:    string & !=""
	id:      (int & >0) | null
	mode:    string & !=""
}
#ReviewGate: {
	github_required_reviews:   int & >=0
	merge_bot_requires_labels: bool
}
#Expected: {
	required_contexts: [...string & !=""]
	merge_gate_context: string & !=""
}
