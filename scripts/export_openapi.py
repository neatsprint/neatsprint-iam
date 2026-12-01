#!/usr/bin/env python3
"""Export the public IAM OpenAPI contract used by `neatsprint-contracts`.

The runtime `app.openapi()` is the source of truth. This script strips the internal and health
paths (documented in the platform `docs/API_SPEC.md` section 4 instead), normalises the metadata,
adds the common RFC 7807 error response and prunes schemas that only internal routes use, so the
published contract stays reviewable.

Usage (from `services/neatsprint-iam`)::

    uv run python scripts/export_openapi.py ../../neatsprint-contracts/openapi/iam.yaml
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

import yaml

from neatsprint_iam.main import app
from neatsprint_iam.settings import settings

PUBLIC_PATHS = frozenset(
    {
        "/auth/login",
        "/auth/refresh",
        "/auth/forgot-password",
        "/auth/reset-password",
        "/auth/social/google",
        "/auth/device-link/start",
        "/auth/device-link/poll",
        "/auth/.well-known/jwks.json",
        "/iam/invitations/accept",
        "/iam/ping",
    }
)

TAG_DESCRIPTIONS = {
    "auth": "Authentication, sessions, password reset and browser-mediated device linking.",
    "users": "Tenant users, profiles, avatars and role assignment.",
    "roles": "Roles, permissions and the permission catalogue.",
    "invitations": "Inviting colleagues and accepting invitations.",
    "notifications": "In-app notifications for the signed-in user.",
    "privacy": "Self-service GDPR export and erasure (NFR-SEC-07).",
    "audit": "Tenant audit log queries.",
    "platform": "Service liveness and metadata.",
}

INFO_DESCRIPTION = """\
Identity, sessions, users, roles, invitations, notifications and self-service privacy.

Every response uses the envelope `{ "data": ..., "meta": { "request_id": ... } }`. Errors are
RFC 7807 problem details with a stable machine-readable `code` (see `common.yaml`).
Authenticated endpoints require a bearer access token; desktop sessions additionally sign each
request with a device proof. Internal service-to-service endpoints are documented in the platform
`docs/API_SPEC.md` section 4 and are not part of this contract.
"""

PROBLEM_REF = "./common.yaml#/components/schemas/ProblemDetail"
ENVELOPE_REF = "./common.yaml#/components/schemas/Envelope"
SCHEMA_REF = re.compile(r"#/components/schemas/([A-Za-z0-9_]+)")
HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete"})

AVATAR_PATH = "/iam/users/{user_id}/avatar"


class _Dumper(yaml.SafeDumper):
    pass


def _represent_string(dumper: yaml.SafeDumper, data: str) -> yaml.ScalarNode:
    return dumper.represent_scalar(
        "tag:yaml.org,2002:str", data, style="|" if "\n" in data else None
    )


_Dumper.add_representer(str, _represent_string)


def _public_path(path: str) -> str | None:
    if not path.startswith("/api/v1/"):
        return None
    return path.removeprefix("/api/v1")


def _tidy_operation_id(operation: dict[str, Any]) -> None:
    operation_id = operation.get("operationId")
    if not operation_id:
        return
    # FastAPI appends the route path; the function name alone is stable and readable.
    operation["operationId"] = operation_id.split("_api_v1_")[0]


def _normalise_operation(operation: dict[str, Any], path: str, method: str) -> None:
    description = operation.get("description") or operation.get("summary")
    if not description:
        description = f"{method.upper()} {path}"
    operation["description"] = description
    _tidy_operation_id(operation)

    if path not in PUBLIC_PATHS:
        operation["security"] = [{"bearerAuth": []}]

    responses = operation.setdefault("responses", {})
    responses.setdefault(
        "default",
        {
            "description": "RFC 7807 problem details.",
            "content": {"application/problem+json": {"schema": {"$ref": PROBLEM_REF}}},
        },
    )

    if path == AVATAR_PATH and method == "get":
        responses["200"] = {
            "description": "Avatar image bytes (content type from the stored object).",
            "content": {"image/*": {"schema": {"type": "string", "format": "binary"}}},
        }
        return

    for status, response in responses.items():
        if not status.startswith("2"):
            continue
        content = response.get("content", {}).get("application/json")
        if content is not None and not content.get("schema"):
            content["schema"] = {"$ref": ENVELOPE_REF}


def _collect_schema_refs(node: Any, found: set[str]) -> None:
    if isinstance(node, dict):
        reference = node.get("$ref")
        if isinstance(reference, str):
            match = SCHEMA_REF.search(reference)
            if match:
                found.add(match.group(1))
        for value in node.values():
            _collect_schema_refs(value, found)
    elif isinstance(node, list):
        for value in node:
            _collect_schema_refs(value, found)


def _prune_schemas(spec: dict[str, Any]) -> None:
    schemas = spec.get("components", {}).get("schemas", {})
    if not schemas:
        return
    pending: set[str] = set()
    _collect_schema_refs(spec.get("paths", {}), pending)
    keep: set[str] = set()
    while pending:
        name = pending.pop()
        if name in keep or name not in schemas:
            continue
        keep.add(name)
        _collect_schema_refs(schemas[name], pending)
    spec["components"]["schemas"] = {name: schemas[name] for name in sorted(keep)}


def normalise(spec: dict[str, Any]) -> dict[str, Any]:
    paths: dict[str, Any] = {}
    used_tags: set[str] = set()
    operation_ids: set[str] = set()
    for raw_path in sorted(spec.get("paths", {})):
        path = _public_path(raw_path)
        if path is None:
            continue
        item = spec["paths"][raw_path]
        for method, operation in item.items():
            if method not in HTTP_METHODS:
                continue
            _normalise_operation(operation, path, method)
            operation_id = operation.get("operationId")
            if operation_id in operation_ids:
                operation["operationId"] = f"{operation_id}_{method}"
            operation_ids.add(operation["operationId"])
            used_tags.update(operation.get("tags", []))
        paths[path] = item

    spec["paths"] = paths
    spec["info"] = {
        "title": "NeatSprint IAM API",
        "version": settings.version,
        "description": INFO_DESCRIPTION,
        "contact": {"name": "NeatSprint", "url": "https://github.com/neatsprint"},
        "license": {"name": "AGPL-3.0-or-later", "identifier": "AGPL-3.0-or-later"},
    }
    spec["servers"] = [{"url": "http://localhost:8000/api/v1", "description": "Local gateway"}]
    spec["tags"] = [
        {"name": tag, "description": TAG_DESCRIPTIONS.get(tag, "IAM endpoints.")}
        for tag in sorted(used_tags)
    ]

    components = spec.setdefault("components", {})
    components.setdefault("securitySchemes", {})["bearerAuth"] = {
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "JWT",
        "description": (
            "RS256 access token issued by neatsprint-iam. Desktop sessions also require the "
            "X-Device-ID and X-Device-Proof headers on every request."
        ),
    }
    _prune_schemas(spec)
    return spec


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output",
        type=Path,
        nargs="?",
        default=Path("../../neatsprint-contracts/openapi/iam.yaml"),
        help="Path of the generated contract.",
    )
    args = parser.parse_args()

    spec = normalise(app.openapi())
    text = yaml.dump(
        spec,
        Dumper=_Dumper,
        sort_keys=False,
        allow_unicode=True,
        width=100,
        default_flow_style=False,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {args.output} ({len(spec['paths'])} paths)")


if __name__ == "__main__":
    main()
