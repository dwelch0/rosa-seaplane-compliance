import "time"

check:        "leftover-cloud-resources"
target:       #Text
collected_at: time.Time
regions: [#Region, ...#Region]
aliases: [...#Alias]
other_aliases: #Count
cluster_sets: [#ClusterSet, ...#ClusterSet]
incomplete: [...#Text]
expected: {grace_hours: int & >0, exceptions: [...#Exception], provenance: #Provenance}

#Text:  string & !=""
#Count: int & >=0
#Region: {
	name: #Text
	volumes: [...#Volume]
	addresses: [...#Address]
	groups: [...#Group]
	balancers: [...#Balancer]
	cluster_tags: [...#Tag]
	unmapped_tags: [...#Tag]
	platform_tag_count: #Count
}
#Volume: {id: #Text, created: time.Time, state: #Text, attachments: #Count}
#Address: {id: #Text, created: null | time.Time, associated: bool}
#Group: {id: #Text, default: bool, interfaces: #Count}
#Balancer: {id: #Text, dns: #Text, targets: #Count}
#Tag: {id: #Text, cluster: string}
#Alias: {id: #Text, target: #Text, target_region: null | #Text, observation: "INVENTORY" | "NXDOMAIN" | "UNRESOLVED"}
#ClusterSet: {cluster: #Text, namespaces: #Count, complete: bool, hosted: [...#Text]}
#Exception: {
	id:      #Text
	subject: #Text
	region:  null | #Text
	expires: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
}
#Provenance: {local: true, file: #Text} | {repository: #Text, path: #Text, branch: #Text, revision: #Text, blob: #Text}
