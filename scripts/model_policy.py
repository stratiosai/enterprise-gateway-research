"""Generate the platform-owned APIM policy for one approved Azure OpenAI deployment."""

import re
from xml.etree import ElementTree as ET

from scenario import guid

TOKEN_RESOURCE = "https://cognitiveservices.azure.com"
ROLE = "Cognitive Services OpenAI User"
API_VERSION = "2024-10-21"
ARM_SCOPE = r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[a-z0-9_.()-]{1,90}/providers/"
ACCOUNT = re.compile(ARM_SCOPE + r"microsoft\.cognitiveservices/accounts/([a-z0-9-]{2,64})", re.IGNORECASE)
IDENTITY = re.compile(ARM_SCOPE + r"microsoft\.managedidentity/userassignedidentities/[a-z0-9_-]{1,128}", re.IGNORECASE)
SAFE_NAME = re.compile(r"[A-Za-z0-9_-]{1,80}")


def validate_binding(authorization, binding, origin):
    scope = ACCOUNT.fullmatch(binding["account_id"])
    identity = IDENTITY.fullmatch(binding["identity_resource_id"])
    if (authorization["mode"] != "delegated" or "downstream_audience" in authorization
            or not scope or not identity or origin != f"https://{scope[2].lower()}.openai.azure.com"
            or binding["role"] != ROLE or binding["api_version"] != API_VERSION
            or not SAFE_NAME.fullmatch(binding["deployment_name"]) or not SAFE_NAME.fullmatch(binding["backend_id"])):
        raise ValueError("model route requires the reviewed deployment, account, gateway backend and existing identity binding")
    guid(scope[1].lower())
    guid(identity[1].lower())
    client = guid(binding["identity_client_id"])
    if client in {guid(value) for value in (*authorization["clients"], authorization["audience"])}:
        raise ValueError("the model gateway identity must be distinct from route callers and the API audience")
    guid(binding["identity_principal_id"])


def generate(authorization, binding, origin):
    validate_binding(authorization, binding, origin)
    root = ET.Element("policies")
    inbound = ET.SubElement(root, "inbound")
    ET.SubElement(inbound, "base")
    validation = ET.SubElement(inbound, "validate-azure-ad-token", {
        "tenant-id": guid(authorization["tenant"]), "header-name": "Authorization",
        "failed-validation-httpcode": "401",
    })
    clients = ET.SubElement(validation, "client-application-ids")
    for client in authorization["clients"]:
        ET.SubElement(clients, "application-id").text = guid(client)
    audiences = ET.SubElement(validation, "audiences")
    ET.SubElement(audiences, "audience").text = guid(authorization["audience"])
    claims = ET.SubElement(validation, "required-claims")
    scope = ET.SubElement(claims, "claim", {"name": "scp", "match": "any", "separator": " "})
    ET.SubElement(scope, "value").text = authorization["claim"]
    ET.SubElement(inbound, "set-backend-service", {"backend-id": binding["backend_id"]})
    ET.SubElement(inbound, "rewrite-uri", {
        "template": f"/openai/deployments/{binding['deployment_name']}/chat/completions",
        "copy-unmatched-params": "false",
    })
    version = ET.SubElement(inbound, "set-query-parameter", {"name": "api-version", "exists-action": "override"})
    ET.SubElement(version, "value").text = binding["api_version"]
    ET.SubElement(inbound, "set-body").text = (
        '@{ var body = context.Request.Body.As<JObject>(); body.Remove("model"); '
        'body.Remove("data_sources"); body["stream"] = false; return body.ToString(); }'
    )
    for header in ("api-key", "Authorization"):
        ET.SubElement(inbound, "set-header", {"name": header, "exists-action": "delete"})
    ET.SubElement(inbound, "authentication-managed-identity", {
        "resource": TOKEN_RESOURCE, "client-id": guid(binding["identity_client_id"]), "ignore-error": "false",
    })
    for section in ("backend", "outbound", "on-error"):
        ET.SubElement(ET.SubElement(root, section), "base")
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode") + "\n"
