# Staged HTTP API module

This module plans an HTTP API in an existing Azure API Management service. It attaches an API-level deny policy before it creates the declared operations. The staged inbound policy returns HTTP 403 before evaluating the parent policies or sending traffic to the backend. The handoff keeps the reviewed team XML for a later operator-controlled activation.

The module creates only the selected APIM API, its deny policy and the explicit operation children. It uses the existing APIM instance and approved HTTPS service URL. API Center metadata is a candidate produced by the handoff. [APIM API resource](https://learn.microsoft.com/en-us/azure/templates/microsoft.apimanagement/2024-05-01/service/apis) · [APIM API policy resource](https://learn.microsoft.com/en-us/azure/templates/microsoft.apimanagement/2024-05-01/service/apis/policies) · [APIM operation resource](https://learn.microsoft.com/en-us/azure/templates/microsoft.apimanagement/2024-05-01/service/apis/operations)

Use the [offline HTTP handoff and proof](../../../docs/publishing-standard.md#render-and-verify-a-staged-http-api) to feed the mock provider real handoff inputs. The plan reviewer requires all the expected resources with their exact API parent, methods, paths, denial policy and origin.

The current review covers create-only staging. Attaching the team XML, effective policy checks, live activation and API Center publication need their own release evidence.
