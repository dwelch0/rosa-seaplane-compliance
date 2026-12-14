check:        "dependency-updates"
target:       string & !=""
collected_at: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
branch:       string & !=""
revision:     string & =~"^[0-9a-f]{40}$"

manifests: [...#Manifest]
configured_updaters: [...#Updater]
open_updates: [...#Update]
expected: #Expected

#Ecosystem: "docker" | "gomod" | "helm" | "npm" | "pip" | "terraform"
#Manifest: {
	ecosystem: #Ecosystem
	path: string & !=""
}
#Updater: {
	name: "dependabot" | "renovate"
	ecosystems: [#Ecosystem, ...#Ecosystem]
}
#Update: {
	number:        int & >0
	author:        string & !=""
	created_at:    string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
	open_weekdays: int & >=0
}
#Expected: {
	updater_bots: [...string & !=""]
	max_weekdays: int & >0
}
