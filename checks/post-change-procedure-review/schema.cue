import "time"

check:        "post-change-procedure-review"
target:       #Text
collected_at: time.Time
covers_date:  string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
branch:       #Text
pull_requests: [...#Pull]
expected: {procedures: [#Procedure, ...#Procedure]}

#Text: string & !=""
#Pull: {
	number:    int & >0
	author:    #Text
	merged_at: time.Time
	changed_paths: [...#Text]
	updated_paths: [...#Text]
	markers: [...#Marker]
}
#Marker: {
	source:      "comment" | "review" | "inline comment"
	reference:   #Text
	author:      #Text | null
	recorded_at: time.Time
	edited_at:   time.Time | null
}
#Procedure: {
	path: #Text
	runbooks: [#Text, ...#Text]
}
