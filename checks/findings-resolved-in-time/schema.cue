import "time"

check:        "findings-resolved-in-time"
target:       #Text
collected_at: time.Time
covers_date:  #Day
findings: [...#Finding]
missing: [...#Gap]
expected: {deadline_days: {violation: int & >0, incomplete: int & >0}, missed_run_days: int & >0}

#Text: string & !=""
#Day:  string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
#Finding: {
	check:        #Text
	target:       #Text
	rule:         #Text
	kind:         "violation" | "incomplete"
	resource_key: null | #Text
	event_day:    null | #Day
	first_seen:   time.Time
	last_seen:    time.Time
	closed_at:    null | time.Time
}
#Gap: {first_day: #Day, last_day: #Day, days: int & >0}
