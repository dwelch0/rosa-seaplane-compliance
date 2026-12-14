"""Normalize deployed telemetry routes and resource policy statements."""

import json
import re
from urllib.parse import urlsplit

from collectors.aws import network
from collectors.aws.gateway import declared_rest_api
from collectors.runtime import CollectionError

METHODS = network.METHODS - {"x-amazon-apigateway-any-method"}
VARIABLE = re.compile(r"\$\{stageVariables\.([A-Za-z0-9_]+)\}")
CONDITION_KEYS = {"aws:principalarn": "identity", "aws:principalorgid": "organization",
                  "aws:principalaccount": "account"}
NEGATIONS = {"arnnotequals", "stringnotequals"}


def writer_assignments(entries, definition):
    """Keep the scoped selectors and roles for Rego to match against the deployed API."""
    for entry in entries:
        selector = entry["match"]
        if (entry["region"] in (None, definition["region"]) and selector["type"] == "apigateway-rest"
                and "telemetry-writers" in entry):
            yield {"name": selector.get("name", ""), "tags": selector.get("tags", {}),
                   "writers": {path: entry["telemetry-writers"].get(path, [])
                               for path in definition["telemetry-write-routes"]}}


def _array(value):
    match value:
        case str():
            return [value]
        case [*values]:
            return values
    raise CollectionError("unexpected list or string in the gateway resource policy")


def statements(document, api_arn):
    match document:
        case str():
            document = json.loads(document)
    match document["Statement"]:
        case {} as statement:
            rows = [statement]
        case [*rows]:
            pass
        case _:
            raise CollectionError("unexpected Statement in the gateway resource policy")
    for row in rows:
        principal = row["NotPrincipal" if "NotPrincipal" in row else "Principal"]
        match principal:
            case {}:
                principal = [value if kind == "AWS" else f"{kind}:{value}"
                             for kind, values in principal.items() for value in _array(values)]
        actions = _array(row["NotAction" if "NotAction" in row else "Action"])
        resources = _array(row["NotResource" if "NotResource" in row else "Resource"])
        yield {
            "effect": row["Effect"].lower(), "principals": _array(principal), "not_principal": "NotPrincipal" in row,
            "actions": [value.lower().removeprefix("execute-api:") for value in actions],
            "not_action": "NotAction" in row, "not_resource": "NotResource" in row,
            "resources": [api_arn + value.removeprefix("execute-api:") if value.startswith("execute-api:") else value
                          for value in resources],
            "conditions": [{"comparison": "not-equal" if operator.lower() in NEGATIONS else operator.lower(),
                            "attribute": CONDITION_KEYS.get(key.lower(), key.lower()), "values": _array(value)}
                           for operator, keys in row.get("Condition", {}).items() for key, value in keys.items()],
        }


def routes(spec, stage, api_arn, tenant_header):
    schemes = spec.get("components", {}).get("securitySchemes", {})
    default_security = spec.get("security", [])
    variables = stage.get("variables", {})
    tenant_parameter = f"integration.request.header.{tenant_header.lower()}"
    for path, methods in sorted(spec["paths"].items()):
        any_method = methods.get("x-amazon-apigateway-any-method")
        for method in sorted(METHODS if any_method is not None else METHODS & methods.keys()):
            operation = methods.get(method, any_method)
            integration = operation.get("x-amazon-apigateway-integration", {})
            kind = integration.get("type", "").lower()
            uri = VARIABLE.sub(lambda match: variables[match[1]], integration.get("uri", ""))
            authorization = sorted([sorted("identity" if schemes[name].get("x-amazon-apigateway-authtype") == "awsSigv4"
                                          else "other" for name in option)
                                    for option in operation.get("security", default_security)])
            yield {
                "path": path, "method": method.upper(), "resource": f"{api_arn}/{stage['stageName']}/{method.upper()}{path}",
                "authorization": authorization, "uri": uri, "integration_path": urlsplit(uri).path,
                "integration_type": "proxy" if kind == "http_proxy" else kind,
                "tenant_sources": sorted(value for key, value in integration.get("requestParameters", {}).items()
                                         if key.lower() == tenant_parameter),
            }


def read_gateway(aws, definition, entries, identity):
    region, name, stage_name = (definition[key] for key in ("region", "name", "stage"))
    api = declared_rest_api(aws, definition)
    stage = network.read(aws, region, "apigateway", "get-stage", "--rest-api-id", api["id"],
                         "--stage-name", stage_name)
    if stage["stageName"] != stage_name:
        raise CollectionError("stage response does not match the declared telemetry stage")
    partition = identity["Arn"].split(":")[1]
    arn = f"arn:{partition}:execute-api:{region}:{identity['Account']}:{api['id']}"
    spec = network.stage_export(aws, region, api["id"], stage)
    observed = list(routes(spec, stage, arn, definition["telemetry-tenant-header"]))
    write_paths = definition["telemetry-write-routes"]
    if not set(write_paths) <= {row["path"] for row in observed if row["method"] == "POST"}:
        raise CollectionError(f"{region}/{name}/{stage_name}: a declared telemetry POST route is absent")
    document = spec.get("x-amazon-apigateway-policy", {"Statement": []})
    return {"name": f"{region}/{name}/{stage_name}", "api": name, "tags": api.get("tags", {}),
            "routes": observed, "statements": list(statements(document, arn)),
            "expected": {"write_paths": write_paths, "assignments": list(writer_assignments(entries, definition))}}
