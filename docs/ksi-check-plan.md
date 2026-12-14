# KSI evidence plan

**ROSAENG-74814 · Wave 1 handoff.** Pick one measurement, agree on the evidence with its owner
and ship one small PR. The goal is verified evidence for every applicable Key Security Indicator
(KSI). Platform fixes and evidence publication have separate reviews.

**Baseline** — 42 checks link to 32 of the 46 KSIs in the [Class C catalog](../fedramp/SOURCE.yaml).
All 32 [Security Decision Record (SDR) entries](../sdr/ksi/) are drafts with gaps. Review all 46
for applicability, including measures another team provides.

Use the [check definitions](../checks/) for mappings and limits. For example,
`git grep -l 'KSI-MLA-LET' -- 'checks/*/check.yaml'` finds the checks behind
[MLA-LET](../sdr/ksi/KSI-MLA-LET.yaml). The [source index](collectors.md) lists reusable readers.
Keep live outcomes, approvals and remediation records private.

## First contributions

Start with Cloud logging or Inventory using synthetic fixtures. The other three need platform evidence for live validation.

| Suggested lead | Start with | Demonstrate before relying on the result |
|---|---|---|
| Cloud logging | [AWS management writes](../checks/aws-manual-changes/) | Split capped queries into bounded UTC windows. Test boundary timestamps, deduplication and a still-capped window. Retain violations even when coverage is incomplete. |
| Inventory | [Leftover resources](../checks/leftover-cloud-resources/) | Join infrastructure tags to immutable hosted-cluster IDs. Test a live cluster, a confirmed deletion and an unknown mapping. Unknown ownership stays incomplete. |
| Supply chain | [Vulnerability deadlines](../checks/aws-vulnerability-findings/) | Reconcile eligible resources with fresh scan records. Test enabled scanners with missing scans. Validate deadlines against representative findings and review suppression handling. |
| API and gateway | [Request audit](../checks/api-audit-trail/) | Deploy gateway-generated IDs before application completion events. Match caller, method and time. Distinguish quiet traffic from lost delivery and test malformed, missing and duplicate events. |
| Networking | [Network paths](../checks/network-path-probes/) | Agree on an allow/deny matrix. Check effective namespace policy and CNI enforcement. Adapt the reader to controlled isolation tests with positive controls. Keep reachability open until results exist. |

## Extend the 32 linked indicators

Start from the gaps in each SDR entry. Extend a check when the question, target and observation
window match. IDs below omit the `KSI-` prefix.

| Work area | Linked indicators | Next evidence to verify |
|---|---|---|
| Delivery | CMT-LMC, CMT-RMV, CMT-VTD, MLA-EVC, SVC-ACM | Tie writes to deployed revisions, reconcile scheduled drift and periodic CI results, compare live objects with Git. |
| Runtime | PIY-GIV, CNA-DFP, CNA-EIS, CNA-IBP, CNA-OFA | Reconcile expected nodes and workloads with a read-only cluster inventory excluding Secrets. Test missing nodes, RBAC, runtime privileges, supported versions, placement and failover. |
| Network and data | CNA-MAT, CNA-RNT, CNA-ULN, CNA-RVP, SVC-VCM, SVC-SIN | Verify isolation, protection under test traffic, authenticated service links, tenant attribution and hosted-cluster encryption. |
| Identity | IAM-AAM, IAM-APM, IAM-ELP, IAM-JIT, IAM-SNU, MLA-ALA | Join rosters, sign-in method, temporary grants and actual use. Include service credentials, effective privileges and attributed log reads. Reconcile expected log groups before counting empty scopes. |
| Monitoring | MLA-LET, MLA-OSM, MLA-RVL | Compare expected events with central delivery, verify archive integrity, then follow a test alert through acknowledgement and triage. |
| Software and secrets | SCR-MIT, SCR-MON, SVC-ASM, SVC-EIS | Match running digests to provenance, SBOMs and scans. Verify dependency alerts and rotation events. Track remediation by resource and test missed days and closure on replay. |
| Lifecycle | SVC-PRR, SVC-RUD, RPL-ABO | Trace a removal request through authorization, teardown, backup disposition and independent closure. Compare each store with approved retention and recovery objectives. |

## Start the 14 unlinked indicators

Confirm ownership and applicability now. For recurring reviews, first obtain a dated decision,
reviewer, scope, follow-up and evidence reference. Automate freshness and completeness where a
reliable source exists. The owner still evaluates effectiveness.

| Suggested lead | Indicators | First deliverable |
|---|---|---|
| Incident response | IAM-SUS | Trace a privileged-account alert or drill to verified containment. Measure elapsed time. |
| Build and release | SVC-VRI | Verify signed provenance against the running digest and an approved signer. Test an untrusted signer. |
| Reliability | RPL-RRO, RPL-ARP, RPL-TRC | Approve recovery time and data-loss objectives, map them to runbooks, then compare timed restore drills and restored contents with both objectives. |
| Change owners | CMT-RVP | Review change outcomes and show which procedure changes followed. |
| Incident owners | INR-AAR, INR-RIR, INR-RPI | Link after-action reports, procedure reviews and cross-incident trend reviews to completed improvements. |
| Governance and training | PIY-RES, PIY-RIS, PIY-RSD, PIY-RVD, CED-RAT | Obtain evidence of executive support and reviews of security investment, secure development, vulnerability disclosure and training effectiveness. Document inherited scope. |

## Finish a contribution

1. Record the clause, source, owner, scope, cadence and expected decision in the tracking issue.
   Identify missing platform signals. Prefix PR titles with `ROSAENG-74814: `.
2. Follow [adding a check](adding-a-check.md). Keep certification IDs in `requirements` and the SDR.
   Test pass, violation and missing evidence with synthetic data. Run `make test` offline.
3. With [read access](credentials.md), run `make run CHECK=<id>` in integration. Verify the decision
   against the source, including a representative observation. Use reviewed, pinned registers.
   Give real findings to platform owners and record unresolved limits in the [SDR](../SDR.md).
4. Have the owner review the measures, automation, validation and remaining risks. For manual or
   inherited measures, record who provides the evidence and why automation is unnecessary or limited.

## Before claiming coverage

- Resolve the [SDR status rule](../SDR.md#implementation-status) for manual and single-check
  measures. Today it requires two or more linked checks, all passing, and no gaps. Add checks
  only for distinct evidence needs.
- Schedule full runs with missed-run alerts and protected history. Run `make sdr` on a full run,
  verify daily metrics and 30-day and annual summaries, then review the shared output.
- Repeat scope and evidence validation in each environment before extending a claim beyond
  integration. Review changes from `python -m tool sync --check` before updating the catalog.
