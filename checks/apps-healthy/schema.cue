import "time"

check:        "apps-healthy"
target:       string & !=""
collected_at: time.Time
covers_date:  string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"

applications: [...#Application]
expected: #Expected

#Application: {
	name: string & !=""
	project: string
	samples: int & >0 & <=1440
	good_samples: int & >=0 & <=samples
	autosync: [...bool]
}
#Expected: {
	minutes: 1440
	minimum_samples: 1296
	unhealthy_minutes: int & >0
}
