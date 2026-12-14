import "time"

check: "rate-limit-enforcement"
target: string & !=""
collected_at: time.Time
covers_date: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
observations: [#Scope]

#Scope: {
	rules: [...#Rule]
	alert_peak: null | 0 | 1
	evaluation: #Evaluation
	running_pods: [...string & !=""]
	enabled: [...#Pod]
	expected: {
		rules: [string & !="", ...string & !=""]
		alert: string & !=""
		evaluation_samples: int & >0
	}
}

#Evaluation: {
	interval_seconds: null | (number & >0)
	age_samples: int & >=0
	failure_samples: int & >=0
	oldest_seconds: null | number
	newest_seconds: null | number
	highest_failure_delta: null | (number & >=0)
}

#Rule: {
	name: string & !=""
	health: string & !=""
	last_error: string
}

#Pod: {
	pod: string & !=""
	value: 0 | 1
}
