# Add a check

Pick a measurement from the [KSI check plan](ksi-check-plan.md) and look for a reader in the [collector source index](collectors.md).

## Declare the scope

- Give the check a certification-neutral ID, title and description. Use a source-specific ID when the policy needs that source's vocabulary. Put framework IDs and the reason for each mapping in `requirements` in `check.yaml`.
- Set `kind`, `targets`, `frequency`, `limits` and `rules`. Use `event` for a UTC day of activity and `state` for the current observation. Choose `repos`, `accounts`, `pipelines`, `clusters` or `gateways`. When a collector needs a shared metrics or limiter account, use `account-from` to resolve it from the named environment block. Workload manifest checks can set `repositories: manifests` to use the declared chart repositories.
- Explain what discovery covers and what the evidence can establish. Declare each rule as `violation` or `incomplete`, with a title and corrective action. The per-target timeout defaults to 30 minutes.

## Collect facts and expectations

Write an executable `collect <target-name>` under `checks/<id>/`. It runs from the repository root with `RSC_ROOT`, `RSC_ENV`, `RSC_CHECK`, `RSC_TARGET` and `RSC_OUT`. Events receive `RSC_DATE`. AWS targets receive `RSC_ACCOUNT` and `AWS_PROFILE`. Pipelines, clusters and gateways carry `RSC_REGION`. Gateway names identify the account, region, API and stage together.

Use named sources from the environment definition and read the complete source inventory for that scope. Registers supply reviewed expectations and exceptions. Include those expectations, the thresholds and register provenance under `expected` in the evidence. Keep deployment names and review decisions in their configuration files.

```python
#!/usr/bin/env python3
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws.client import Aws
from collectors.runtime import envelope, run
from tool import environment


def read_region(aws, region):
    groups = []
    for group in aws.list("ec2", "describe-security-groups", "SecurityGroups", region=region):
        egress = [
            {"protocol": rule["IpProtocol"], "cidrs": [row["CidrIp"] for row in rule.get("IpRanges", [])]}
            for rule in group["IpPermissionsEgress"]
        ]
        groups.append({"id": group["GroupId"], "egress": egress})
    return {"name": region, "groups": groups}


def collect(target):
    aws = Aws(os.environ["AWS_PROFILE"])
    return envelope(target, regions=[read_region(aws, region) for region in environment.load()["regions"]])


if __name__ == "__main__":
    run(collect)
```

A collector emits one evidence document or exits nonzero. Use returned fields directly when the API guarantees them. Raise `CollectionError` for a failed or unusable read. For legitimate partial data such as a service row cap, keep the useful facts, record reasons in one top-level `incomplete` list and echo them through one incomplete rule. State the partial source in `limits`.

Put the required evidence shape in `schema.cue` and use closed definitions for nested objects. Use an optional field only when that fact can be absent. Count items excluded by a justified collection filter. An empty inventory can pass once the listing is complete and the scope explains the empty case.

## Make the policy decide

Write `policy.rego` in `package checks.<id_with_underscores>` and guard its denials with `applies`. Use the required schema fields directly. Keep threshold comparisons, exception matching and compliance decisions in Rego.

Give `glob.match` explicit delimiters. Use `[":"]` for Kubernetes actors and `[":", "/"]` for ARN and resource subjects. Test that a wildcard cannot consume either boundary.

```rego
package checks.example_egress

import rego.v1

applies if input.check == "example-egress"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
    applies
    some region in input.regions
    some group in region.groups
    some rule in group.egress
    rule.protocol == "-1"
    "0.0.0.0/0" in rule.cidrs
    msg := with_rule("egress.unrestricted", sprintf("%s: group %s allows unrestricted IPv4 egress", [region.name, group.id]))
}
```

Return strings ending in `[rule: <id>]`. Keep one evidence JSON per check and target. These conventions preserve the [complyctl contract](gemara-complyctl.md#the-contract-the-core-must-keep-so-this-stays-cheap).

## Test and review

- Use one base object in `policy_test.rego`. For every rule, test that it fires and test a near-identical case where it stays quiet. Keep a regression for each bug the check replaces.
- Use [shared offline fakes](../tests/fakes.py) in `test_collect.py`. Test realistic normalized output, each important normalization branch and a failed service read. Keep pass and fail fixtures small, schema-valid and synthetic. The fail fixture should produce a violation.
- Keep `collect` within 120 lines plus at most one 150-line helper. Aim for 90 lines of policy, 60 of CUE, 150 per test file and 60 per fixture. Explain an overage in the commit when the rule needs more space.
- Run `make test` and `.venv/bin/python -m tool check-consistency`. With authorized credentials, run `make run CHECK=<id>` and review the private verdicts, findings and evidence size. Record any live verification that could not run.
- Remove replaced readers, schemas and tests after their last caller leaves. Update the [source index](collectors.md) and any [SDR drafts](../SDR.md) affected by the new evidence.

## Mistakes we already made

- Judge the required contexts on the last commit. The overall GitHub status rollup includes Tide and unrelated pending or neutral contexts.
- Attribute Prow's labels to the configured labeler and read human LGTM commands. Use the reviewed commit SHA to reject stale GitHub approvals.
- Anchor the first-parent review boundary to GitHub's verified PR merge time. A commit timestamp can move backwards.
- Read pipeline push filters before requiring deployment containment. Read the PR file list across pages and include both paths of a rename.
- A private repository needs Commit statuses read. Treat required check runs the token cannot see as incomplete.
- Handle missing evidence and unreachable targets explicitly. A complete day with zero events can pass.
- CloudTrail LookupEvents accepts one filter at a time, up to 50 events per call, at two calls per second per account and region. It covers 90 days of management events. Filter by key or user. Drop events exactly at the exclusive end of the day.
- Guard every Rego denial. Every policy can be evaluated against another check's fixture.
- Match gateway checks to declared stages. An unrelated account is outside the check's scope.
- Confirm Security Hub controls against the provider's definitions and apply their verified account or resource scope. Keep independent evidence for controls the provider does not assess.
- In Bash, capture the command status immediately. After an `if`, `$?` can be zero. Commands inside functions called by `if` need explicit error handling.
- Build fake account IDs at runtime. Random hashes can contain runs of account-length digits.
- IAM rejects parentheses and semicolons in tag values. The role tool checks tags before applying them.
- Use the tested SigV4 helper for metrics queries. Spaces and commas in query strings can invalidate signatures produced by curl.
- Renew expired Kerberos tickets with `kinit`. Keep mock AWS credentials out of live runs.
- Investigate failing checks against the source evidence. Preserve real findings.
- Audit first-parent branch changes and use the status evidence available at merge time. Later reruns can hide earlier failures in a current rollup.
- Match a deployment failure against the execution that came after it. An earlier success for the same revision cannot recover a later failure.
- Compare broad identity grants even when an explicit deny or action exclusion appears in the same policy.
- Keep registers for reviewed expectations. Copying observed activity into a register hides the changes the policy needs to review.
- Read health and delivery data for the full declared window. A handful of good samples or an unexplained empty result provides incomplete evidence.
