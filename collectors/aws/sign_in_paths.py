"""Read account federation providers and public application listener actions."""

from urllib.parse import unquote, urlsplit
from xml.etree import ElementTree

from collectors.aws import dos
from collectors.runtime import CollectionError

SAML_ENTITY = "{urn:oasis:names:tc:SAML:2.0:metadata}EntityDescriptor"


def oidc_issuer(url):
    issuer = url if "://" in url else f"https://{url}"
    parsed = urlsplit(issuer)
    if parsed.scheme != "https" or not parsed.hostname or parsed.query or parsed.fragment or parsed.username:
        raise CollectionError("OIDC issuer is not a valid HTTPS identifier")
    return issuer


def providers(aws):
    for row in aws.list("iam", "list-saml-providers", "SAMLProviderList"):
        arn = row["Arn"]
        response = aws.call("iam", "get-saml-provider", "--saml-provider-arn", arn)
        metadata = response["SAMLMetadataDocument"]
        try:
            root = ElementTree.fromstring(unquote(metadata) if metadata.startswith("%") else metadata)
        except ElementTree.ParseError:
            raise CollectionError("invalid SAML federation metadata") from None
        if root.tag != SAML_ENTITY or not root.attrib.get("entityID"):
            raise CollectionError("SAML metadata has no single issuer")
        yield {"protocol": "saml", "name": arn.split(":saml-provider/", 1)[1],
               "issuer": root.attrib["entityID"], "client_ids": []}
    for row in aws.list("iam", "list-open-id-connect-providers", "OpenIDConnectProviderList"):
        arn = row["Arn"]
        response = aws.call("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", arn)
        yield {"protocol": "oidc", "name": arn.split(":oidc-provider/", 1)[1],
               "issuer": oidc_issuer(response["Url"]), "client_ids": sorted(response["ClientIDList"])}


def cognito_issuer(arn):
    _, partition, service, region, _, resource = arn.split(":", 5)
    prefix, pool = resource.split("/", 1)
    if service != "cognito-idp" or prefix != "userpool" or not region or not pool:
        raise CollectionError("invalid Cognito user pool ARN")
    suffix = "amazonaws.com.cn" if partition == "aws-cn" else "amazonaws.com"
    return f"https://cognito-idp.{region}.{suffix}/{pool}"


def action_facts(row):
    kind = row["Type"]
    if kind == "authenticate-oidc":
        config = row["AuthenticateOidcConfig"]
        return {"type": "authenticate", "issuer": oidc_issuer(config["Issuer"]),
                "unauthenticated": config.get("OnUnauthenticatedRequest", "authenticate")}
    if kind == "authenticate-cognito":
        config = row["AuthenticateCognitoConfig"]
        return {"type": "authenticate", "issuer": cognito_issuer(config["UserPoolArn"]),
                "unauthenticated": config.get("OnUnauthenticatedRequest", "authenticate")}
    if kind == "jwt-validation":
        return {"type": "authenticate", "issuer": oidc_issuer(row["JwtValidationConfig"]["Issuer"]),
                "unauthenticated": "deny"}
    return {"type": kind, "issuer": None, "unauthenticated": None}


def region_listeners(aws, region):
    for balancer in dos.load_balancers(aws, region):
        if balancer["Type"] != "application":
            continue
        for listener, rules in dos.listeners(aws, region, balancer["LoadBalancerArn"]):
            yield {"balancer": balancer["LoadBalancerName"], "region": region,
                   "protocol": listener["Protocol"], "port": listener["Port"],
                   "rules": [{"name": rule["name"], "actions": [action_facts(row) for row in rule["actions"]]}
                             for rule in rules]}
