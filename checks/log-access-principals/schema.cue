import "time"

check:        "log-access-principals"
target:       #Text
collected_at: time.Time
groups: [...#Group]
principals: [...#Principal]
excluded_service_linked_roles: int & >=0
expected: {readers: [...#Reader], provenance: null | #Provenance}

#Text:        string & !=""
#PrincipalID: string & =~"^iam:(role|user)/[A-Za-z0-9+=,.@_-]+$"
#Reader: {principal: #Text, groups: [#Text, ...#Text], region: #Text | null}
#Provenance: {local: true, file: #Text} | {
	repository: #Text
	path:       #Text
	branch:     #Text
	revision:   #Text
	blob:       #Text
}

#Principal: {
	principal: #PrincipalID
	policies: [...#Text]
	boundary: #Text | null
}

#Group: {
	region:         #Text
	group:          #Text
	listed_streams: int & >=0
	intersections: [...#Intersection]
}

#Intersection: {
	action: "logs:filterlogevents" | "logs:getqueryresults" | "logs:startquery" | "logs:getlogevents"
	allow: [...#Text]
	deny: [...#Text]
	resources: int & >0
}
