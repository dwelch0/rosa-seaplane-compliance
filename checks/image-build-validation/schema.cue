import "time"

check:             "image-build-validation"
target:            #Text
collected_at:      time.Time
covers_date:       string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
branch:            #Text
merged_pull_count: int & >=0
pull_requests: [...#Pull]
build_history: [...#History]
expected: {pins: [#ExpectedPin, ...#ExpectedPin]}
incomplete: [...#Text]

#Text: string & !=""
#SHA:  string & =~"^[0-9a-f]{40}$"
#Pull: {
	number:    int & >0
	revision:  #SHA
	parent:    #SHA
	merged_at: time.Time
	pins: [#Change, ...#Change]
}
#Change: {
	path:     #Text
	key:      #Text
	before:   #Text | null
	after:    #Text | null
	revision: #SHA | null
}
#ExpectedPin: {
	path:             #Text
	key:              #Text
	repository:       #Text
	build_context:    #Text
	contract_context: #Text
	build_app:        #Text
}
#History: {
	repository: #Text
	revision:   #SHA
	complete:   bool
	runs: [...#Run]
}
#Run: {
	id:           int & >0
	name:         #Text
	producer:     #Text | null
	started_at:   time.Time | null
	completed_at: time.Time | null
	result:       #Text | null
}
