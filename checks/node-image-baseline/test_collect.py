import base64
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).parent
sys.path.insert(0, str(CHECK.resolve().parents[1]))

from collectors.aws.client import AwsError
from collectors.aws.node_inventory import role_policy_facts, session_statements
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, FakeGh, set_env

REGION = "eu-west-1"
REVISION = "a" * 40
ACCOUNT = "fixture"
PIPELINE = "observer"
REPO = "example/platform"
IMAGE = "ami-aaaaaaaa"
ARN = "arn:aws:iam::" + "0" * 12 + ":instance-profile/path/example"
POLICY = "arn:aws:iam::aws:policy/Example"
REGIONS = ("ec2", "describe-regions", REGION)
NODES = ("ec2", "describe-instances", REGION)
IMAGES = ("ec2", "describe-images", REGION)
CONFIG = {"node-images": {"repository": REPO, "configuration": "defaults.yaml", "pin-key": "node.image",
                          "owners": {"amazon": ["example-*"]}},
          "deployment": {"repository": REPO, "pipelines": [{"name": "example-cluster-pipeline", "account": PIPELINE, "region": REGION}]},
          "thresholds": {"node-max-age-days": 21}, "name": "fixture", "records": {},
          "clusters": [{"name": "example-cluster", "account": ACCOUNT, "region": REGION}], "regions": [REGION]}


def source():
    def instances(*flags):
        if flags != ("--region", REGION, "--filters", "Name=instance-state-name,Values=running"):
            raise AssertionError("running node inventory must request the running filter")
        return {"Reservations": [{"Instances": [{"InstanceId": "excluded", "Tags": [{"Key": "Name", "Value": "one"}]},
                                               {"InstanceId": "i-example", "ImageId": IMAGE,
                                                "LaunchTime": "2026-01-01T03:04:05+00:00",
                                                "Tags": [{"Key": "aws:eks:cluster-name", "Value": "example-cluster"},
                                                         {"Key": "karpenter.sh/nodepool", "Value": "example-pool"},
                                                         {"Key": "seaplane.io/hcp-slot", "Value": "01"}],
                                                "IamInstanceProfile": {"Arn": ARN},
                                                "MetadataOptions": {"HttpPutResponseHopLimit": 2, "HttpTokens": "required", "HttpEndpoint": "enabled"}}]}]}
    return {
        REGIONS: {"Regions": [{"RegionName": REGION, "OptInStatus": "opt-in-not-required"},
                              {"RegionName": "eu-central-2", "OptInStatus": "not-opted-in"}]},
        NODES: instances,
        IMAGES: {"Images": [{"ImageId": IMAGE, "OwnerId": "example-owner", "Name": "example-image",
                             "CreationDate": "2025-12-01T01:02:03.222Z"}]},
        ("iam", "get-instance-profile"): {"InstanceProfile": {"Arn": ARN, "Roles": [{"RoleName": "example-role"}]}},
        ("iam", "list-attached-role-policies"): {"AttachedPolicies": [{"PolicyArn": POLICY}]},
        ("iam", "list-role-policies"): {"PolicyNames": ["inline-example"]},
        ("iam", "get-policy"): {"Policy": {"Arn": POLICY, "DefaultVersionId": "v2"}},
        ("iam", "get-policy-version"): {"PolicyVersion": {"VersionId": "v2", "IsDefaultVersion": True,
            "Document": {"Statement": [{"Effect": "Allow", "Action": "SSMMessages:*", "Resource": "*"}]}}},
        ("iam", "get-role-policy"): {"RoleName": "example-role", "PolicyName": "inline-example",
            "PolicyDocument": {"Statement": {"Effect": "Allow", "Action": "ssm:StartSession", "Resource": "example-target"}}},
    }


def pipeline_source(sha=REVISION):
    return FakeAws({
        ("codepipeline", "list-pipeline-executions", REGION): {"pipelineExecutionSummaries": [
            {"startTime": "2026-01-02T03:04:05Z", "status": "Failed", "pipelineExecutionId": "new-failed"},
            {"startTime": "2026-01-01T03:04:05Z", "status": "Succeeded", "pipelineExecutionId": "applied"},
        ]},
        ("codepipeline", "list-action-executions", REGION): {"actionExecutionDetails": [
            {"status": "Succeeded", "output": {"outputVariables": {"APPLIED": "true", "APPLIED_SHA": sha}}},
        ]},
    })


def pinned_source(text=f"node:\n  image: {IMAGE}\n"):
    url = f"repos/{REPO}/contents/defaults.yaml?ref={REVISION}"
    return FakeGh({url: {"type": "file", "encoding": "base64", "content": base64.b64encode(text.encode()).decode()}})


class NodeBaselineCollectorTests(unittest.TestCase):
    def collect(self, aws, deploy=None, gh=None):
        fn = runpy.run_path(str(CHECK / "collect"))["collect"]
        routed = {f"rsc-{ACCOUNT}-ro": aws, f"rsc-{PIPELINE}-ro": deploy or pipeline_source()}
        record = {"entries": [{"kind": "node-image", "id": "reviewed-image", "subject": IMAGE,
                               "region": REGION, "expires": "2026-03-01"},
                              {"kind": "leftover"}],
                  "provenance": {"local": True, "file": "exceptions.yaml"}}
        with set_env(RSC_CHECK="node-image-baseline", AWS_PROFILE=f"rsc-{ACCOUNT}-ro", RSC_DATE=None), \
                patch.dict(fn.__globals__, read_register=unittest.mock.Mock(return_value=record)):
            result = fn(ACCOUNT, aws_factory=routed.__getitem__, gh=gh or pinned_source(), config=CONFIG)
            fn.__globals__["read_register"].assert_called_once_with(unittest.mock.ANY, CONFIG["records"], "exceptions",
                                                                   environment=CONFIG["name"], account=ACCOUNT)
        return result

    def test_inventory_and_exact_applied_pin(self):
        aws, deploy, gh = FakeAws(source()), pipeline_source(), pinned_source()
        result = self.collect(aws, deploy, gh)
        region, = result["regions"]
        self.assertEqual(region["excluded"], 1)
        node, = region["nodes"]
        self.assertEqual((node["clusters"], node["tags"]["seaplane.io/hcp-slot"], node["metadata_hops"], node["role"]),
                         (["example-cluster"], "01", 2, "example-role"))
        self.assertEqual(region["images"][IMAGE], {"name": "example-image", "owner": "example-owner",
                                                  "owner_alias": None, "created_at": "2025-12-01T01:02:03Z"})
        role = result["roles"]["example-role"]
        self.assertEqual((role["attached"], role["inline"]), ([POLICY], ["inline-example"]))
        self.assertEqual(len(role["session_statements"][0]["capabilities"]), 4)
        self.assertEqual(role["session_statements"][1]["capabilities"], ["start-session"])
        self.assertIn("pipelineExecutionId=applied", deploy.calls[-1][-1])
        self.assertEqual(gh.calls, [(f"repos/{REPO}/contents/defaults.yaml?ref={REVISION}",)])
        self.assertEqual(result["expected"]["pins"], [{"cluster": "example-cluster", "region": REGION,
                         "pipeline": "example-cluster-pipeline", "revision": REVISION, "image": IMAGE}])
        self.assertEqual(len(result["expected"]["exceptions"]), 1)

    def test_no_nodes_needs_no_image_iam_or_pipeline_reads(self):
        responses = source()
        result = self.collect(FakeAws({REGIONS: responses[REGIONS], NODES: {"Reservations": []}}), FakeAws({}), FakeGh({}))
        self.assertEqual((result["regions"][0]["nodes"], result["roles"], result["expected"]["pins"]), ([], {}, []))

    def test_missing_image_or_applied_revision_fails_collection(self):
        source_with_missing_image = {**source(), IMAGES: {"Images": []}}
        with self.assertRaisesRegex(CollectionError, "every requested image"):
            self.collect(FakeAws(source_with_missing_image))
        with self.assertRaisesRegex(CollectionError, "no applied provisioning revision"):
            self.collect(FakeAws(source()), pipeline_source(sha=""))

    def test_failed_inventory_read_and_policy_read_propagate(self):
        for key in (NODES, ("iam", "get-policy-version")):
            with self.subTest(key=key), self.assertRaisesRegex(AwsError, "AccessDenied"):
                self.collect(FakeAws({**source(), key: AwsError("AccessDenied")}))

    def test_explicit_null_pin_uses_fallback_and_missing_key_errors(self):
        evidence = self.collect(FakeAws(source()), gh=pinned_source("node: null\n"))
        self.assertIsNone(evidence["expected"]["pins"][0]["image"])
        with self.assertRaisesRegex(CollectionError, "does not contain the declared pin"):
            self.collect(FakeAws(source()), gh=pinned_source("other: null\n"))

    def test_not_action_retains_grant_with_ordinary_exclusion(self):
        statement = {"Effect": "Allow", "NotAction": ["Organizations:*", "ssm:StartSession"], "Resource": "*"}
        grant, = session_statements("example", {"Statement": statement})
        self.assertEqual(len(grant["capabilities"]), 4)
        self.assertNotIn("start-session", grant["capabilities"])
        self.assertEqual(role_policy_facts(FakeAws({}), set()), {})
