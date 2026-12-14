import "time"

check:        "no-long-term-keys"
target:       string & !=""
collected_at: time.Time
generated_at: time.Time
root:         #Root
users: [...#User]
expected: {
	key_exceptions: [...{id: #Text, subject: #Text, expires: #Text}]
	provenance: {...}
}

#Text: string & !=""

#Root: {
	access_key_present: bool
	active_access_keys: int & >=0 & <=2
	console_password:   bool
}

#User: {
	name:               string & !=""
	active_access_keys: int & >=0 & <=2
	console_password:   bool
}
