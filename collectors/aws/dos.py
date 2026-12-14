"""Read public gateway, load-balancer, WAF and Shield settings."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from collectors.aws import network
from collectors.runtime import CollectionError

# AWS serves CloudFront's WAF and Shield control planes from this region.
GLOBAL_REGION = "us-east-1"
RATE_FIELDS = {"rest": ("throttlingRateLimit", "throttlingBurstLimit"),
               "v2": ("ThrottlingRateLimit", "ThrottlingBurstLimit")}


def stamp(kind, name, region, **fields):
    return {"type": kind, "name": name, "region": region, "tags": {}, "default_endpoint": False,
            "units": [], "shield_protected": False, **fields}


def unit(name, protocol, **fields):
    return {"name": name, "protocol": protocol, "tls_policy": None, "rules": [], "routes": [],
            "waf": False, "rate_rules": [], **fields}


def _authorization(scheme):
    if scheme.get("x-amazon-apigateway-authtype") == "awsSigv4":
        return "aws-iam"
    provider = scheme.get("x-amazon-apigateway-authorizer", {}).get("type", "").lower()
    return "oidc" if provider in {"jwt", "cognito_user_pools"} else "other"


def _rest_settings(overrides, path, method):
    escaped = path.replace("~", "~0").replace("/", "~1")
    found = [overrides[key] for key in {f"{path}/{method}", f"{path.lstrip('/')}/{method}",
                                        f"{escaped}/{method}"} if key in overrides]
    if len(found) > 1:
        raise CollectionError("ambiguous request throttle settings")
    return found[0] if found else {}


def routes(spec, defaults, overrides, version):
    rate, burst = RATE_FIELDS[version]
    schemes = {name: _authorization(scheme)
               for name, scheme in spec.get("components", {}).get("securitySchemes", {}).items()}
    rows = []
    for path, operations in sorted(spec["paths"].items()):
        for verb in sorted(network.METHODS & operations.keys()):
            operation = operations[verb]
            method = "ANY" if verb == "x-amazon-apigateway-any-method" else verb.upper()
            name = "$default" if operation.get("isDefaultRoute") else f"{method} {path}"
            if version == "rest":
                override = _rest_settings(overrides, path, "*" if method == "ANY" else method)
            else:
                override = overrides.get(name, {})
            security = operation.get("security", spec.get("security", []))
            authorization = [sorted({schemes[name] for name in option}) for option in security] or [[]]
            settings = defaults | override
            rows.append({"name": name, "method": method, "authorization": authorization,
                         "rate": settings.get(rate), "burst": settings.get(burst)})
    if not rows:
        raise CollectionError("deployed gateway export contains no routes")
    return rows


def _http_export(aws, region, api, stage):
    with TemporaryDirectory() as directory:
        path = Path(directory) / "stage.json"
        aws.call("apigatewayv2", "export-api", "--api-id", api, "--stage-name", stage,
                 "--specification", "OAS30", "--output-type", "JSON", "--include-extensions",
                 "--region", region, str(path), region=region)
        return json.loads(path.read_text())


def rate_rules(acl):
    rules = []
    for row in sorted(acl["Rules"], key=lambda rule: rule["Priority"]):
        statement = row["Statement"]
        rate = statement.get("RateBasedStatement", {})
        action = next(iter(row.get("Action", {})), "Count" if "Count" in row.get("OverrideAction", {}) else "Group")
        rules.append({"action": action, "aggregation": rate.get("AggregateKeyType", ""),
                      "limit": rate.get("Limit"), "scoped": "ScopeDownStatement" in rate})
    return rules


def regional_waf(aws, region, arn):
    acl = aws.call("wafv2", "get-web-acl-for-resource", "--resource-arn", arn,
                   "--region", region, region=region).get("WebACL")
    return {"waf": acl is not None, "rate_rules": rate_rules(acl) if acl is not None else []}


def rest_points(aws, region, partition):
    for api in aws.list("apigateway", "get-rest-apis", "items", region=region):
        if not network.public_endpoint(api):
            continue
        stages = []
        for stage in aws.list("apigateway", "get-stages", "item", "--rest-api-id", api["id"], region=region):
            name, settings = stage["stageName"], stage.get("methodSettings", {})
            spec = network.stage_export(aws, region, api["id"], stage)
            arn = f"arn:{partition}:apigateway:{region}::/restapis/{api['id']}/stages/{name}"
            stages.append(unit(name, "stage", routes=routes(spec, settings.get("*/*", {}), settings, "rest"),
                               **regional_waf(aws, region, arn)))
        yield stamp("apigateway-rest", api["name"], region, units=stages, tags=api.get("tags", {}),
                    default_endpoint=not api.get("disableExecuteApiEndpoint", False))


def http_points(aws, region):
    for api in aws.list("apigatewayv2", "get-apis", "Items", region=region):
        protocol = api["ProtocolType"]
        kind = {"HTTP": "apigateway-http", "WEBSOCKET": "apigateway-websocket"}[protocol]
        stages = []
        if protocol == "HTTP":
            for stage in aws.list("apigatewayv2", "get-stages", "Items", "--api-id", api["ApiId"], region=region):
                name = stage["StageName"]
                spec = _http_export(aws, region, api["ApiId"], name)
                settings = stage.get("DefaultRouteSettings", {}), stage.get("RouteSettings", {})
                stages.append(unit(name, "stage", routes=routes(spec, *settings, "v2")))
        yield stamp(kind, api["Name"], region, units=stages, tags=api.get("Tags", {}),
                    default_endpoint=not api.get("DisableExecuteApiEndpoint", False))


def load_balancers(aws, region):
    return (row for row in aws.list("elbv2", "describe-load-balancers", "LoadBalancers", region=region)
            if row["Scheme"] == "internet-facing")


def _actions(rows):
    if len(rows) <= 1:
        return rows
    if len({row["Order"] for row in rows}) != len(rows):
        raise CollectionError("duplicate listener action order")
    return sorted(rows, key=lambda row: row["Order"])


def listeners(aws, region, balancer):
    for row in aws.list("elbv2", "describe-listeners", "Listeners", "--load-balancer-arn", balancer, region=region):
        protocol = row["Protocol"]
        if row["ListenerArn"].split(":")[-1].startswith("listener/app/"):
            rules = aws.list("elbv2", "describe-rules", "Rules", "--listener-arn", row["ListenerArn"], region=region)
            if sum(rule["IsDefault"] for rule in rules) != 1:
                raise CollectionError("listener rule inventory has no single default")
        else:
            rules = [{"Priority": "default", "Actions": row["DefaultActions"]}]
        yield row, [{"name": rule["Priority"], "actions": _actions(rule["Actions"])} for rule in rules]


def shield(aws):
    state = aws.call("shield", "get-subscription-state", "--region", GLOBAL_REGION, region=GLOBAL_REGION)["SubscriptionState"]
    if state == "INACTIVE":
        return state, set()
    if state != "ACTIVE":
        raise CollectionError("unknown Shield subscription state")
    return state, {row["ResourceArn"] for row in aws.list("shield", "list-protections", "Protections", region=GLOBAL_REGION)}
