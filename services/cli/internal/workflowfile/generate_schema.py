#!/usr/bin/env python3
"""Writes schema.json from the gateway swagger: the definitions a workflow file
may contain. Usage: generate_schema.py <gateway.swagger.json>"""
import json
import pathlib
import sys

ROOTS = ["agent_serviceCreateAgentDefinitionRequest", "GatewayCreateAgentDefinitionVersionBody",
         "agent_serviceAgentDefinition", "agent_serviceAgentDefinitionVersion"]


def shape(node, definitions, seen):
    if "$ref" in node:
        name = node["$ref"].rsplit("/", 1)[1]
        if name not in seen:
            seen[name] = None
            seen[name] = shape(definitions[name], definitions, seen)
        return {"ref": name}
    if node.get("type") == "array":
        return {"items": shape(node["items"], definitions, seen)}
    if "properties" in node:
        return {"fields": {k: shape(v, definitions, seen) for k, v in sorted(node["properties"].items())}}
    if isinstance(node.get("additionalProperties"), dict):
        return {"values": shape(node["additionalProperties"], definitions, seen)}
    return {}


def main():
    definitions = json.loads(pathlib.Path(sys.argv[1]).read_text())["definitions"]
    seen = {}
    for root in ROOTS:
        shape({"$ref": "#/definitions/" + root}, definitions, seen)
    out = pathlib.Path(__file__).with_name("schema.json")
    out.write_text(json.dumps(seen, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
