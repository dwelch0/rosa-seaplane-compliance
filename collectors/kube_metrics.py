"""Read comparable Kubernetes inventory metrics at one instant."""
import json
import os
import time

from collectors.aws.client import Aws
from collectors.aws.gateway import declared_rest_api, read_credentials
from collectors.prometheus import Metrics
from collectors.runtime import CollectionError
from tool.aws_access import readonly_profile


class InventoryMetrics(Metrics):
    def instant(self, promql, at):
        return self._get("/api/v1/query", {"query": promql, "time": f"{at:.0f}",
                                          "partial_response": "false"})["result"]


def cluster_metrics(config, target, factory=InventoryMetrics):
    settings = config["metrics"]
    if not settings or target not in settings["clusters"]:
        raise CollectionError("cluster is absent from metrics routing")
    account = settings["account"]
    gateways = [gateway for gateway in config["gateways"]
                if gateway["account"] == account and gateway.get("telemetry-write-routes")]
    if len(gateways) != 1:
        raise CollectionError("expected one declared telemetry gateway in the metrics account")
    gateway = gateways[0]
    aws = Aws(readonly_profile(account))
    api = declared_rest_api(aws, gateway)
    region = gateway["region"]
    url = f"https://{api['id']}.execute-api.{region}.amazonaws.com/{gateway['stage']}"
    return factory(url, read_credentials(aws), region, timeout=float(os.getenv("RSC_METRICS_TIMEOUT", "30")))


class Snapshot:
    def __init__(self, client, cluster):
        self.client = client
        self.selector = "{cluster=" + json.dumps(cluster)
        self.at = time.time()

    def rows(self, metric, incomplete, filters=""):
        series = metric + self.selector + filters + "}"
        # The unlabelled total detects a missing marker or a truncated vector.
        result = self.client.instant(f"{series} or count({series}) or vector(0)", self.at)
        rows = [row for row in result if row["metric"]]
        totals = [float(row["value"][1]) for row in result if not row["metric"]]
        if totals != [len(rows)]:
            incomplete.append(f"{metric} returned an incomplete series inventory")
        return rows
