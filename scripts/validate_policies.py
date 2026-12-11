"""Validate the Azure Policy definitions, the initiative, and the alert queries.

Policy definitions (policies/definitions/*.json):
  - file name matches `name`, kebab case
  - displayName, description, mode, metadata.category, metadata.controls present
  - mode is All or Indexed
  - an `effect` parameter with allowedValues and a defaultValue inside them
  - policyRule.then.effect reads the effect parameter
  - policyRule.if tests the resource `type`
  - every `field` is type, location, a tags[...] expression, or a Microsoft.* alias
  - every parameter referenced in the rule is declared
  - metadata.controls are known control ids

Initiative (policies/initiative/*.json):
  - references every definition exactly once, by file name

Alerts (examples/alerts/*.yaml):
  - name matches file name, required fields present, severity 0 to 4
  - query starts with the declared table and AzureActivity queries filter on OperationNameValue
  - frequency is an ISO 8601 duration, controls are known ids
"""
import json
import re
import sys

import yaml

from catalog import ROOT, load

DEFS = ROOT / "policies" / "definitions"
INITS = ROOT / "policies" / "initiative"
ALERTS = ROOT / "examples" / "alerts"

NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
FIELD_RE = re.compile(r"^(type|location|name|kind|tags\['[A-Za-z0-9_.-]+'\]|Microsoft\.[A-Za-z]+/[A-Za-z0-9/.\[\]*]+)$")
PARAM_RE = re.compile(r"parameters\('([A-Za-z0-9_]+)'\)")
DURATION_RE = re.compile(r"^PT\d+[MH]$")
TABLES = ("AzureActivity", "AuditLogs", "SigninLogs")
ALERT_FIELDS = ("name", "title", "severity", "controls", "table", "frequency", "rationale", "query")


def walk_fields(node, out):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "field" and isinstance(value, str):
                out.append(value)
            walk_fields(value, out)
    elif isinstance(node, list):
        for item in node:
            walk_fields(item, out)


def check_definition(path, known, errors):
    rel = path.relative_to(ROOT)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"{rel}: invalid JSON: {exc}")
        return None
    name = doc.get("name")
    if name != path.stem or not NAME_RE.match(name or ""):
        errors.append(f"{rel}: name must equal the kebab case file name")
    p = doc.get("properties") or {}
    for key in ("displayName", "description", "mode", "policyRule", "parameters"):
        if not p.get(key):
            errors.append(f"{rel}: missing properties.{key}")
    if p.get("mode") not in ("All", "Indexed"):
        errors.append(f"{rel}: mode must be All or Indexed")
    meta = p.get("metadata") or {}
    if not meta.get("category"):
        errors.append(f"{rel}: missing metadata.category")
    controls = meta.get("controls") or []
    if not controls:
        errors.append(f"{rel}: missing metadata.controls")
    for cid in controls:
        if cid not in known:
            errors.append(f"{rel}: unknown control {cid}")

    params = p.get("parameters") or {}
    effect = params.get("effect") or {}
    allowed = effect.get("allowedValues") or []
    if not allowed or effect.get("defaultValue") not in allowed:
        errors.append(f"{rel}: effect parameter needs allowedValues containing defaultValue")
    if "Disabled" not in allowed:
        errors.append(f"{rel}: effect should allow Disabled so an assignment can switch it off")

    rule = p.get("policyRule") or {}
    if (rule.get("then") or {}).get("effect") != "[parameters('effect')]":
        errors.append(f"{rel}: then.effect must be [parameters('effect')]")
    fields = []
    walk_fields(rule.get("if"), fields)
    if "type" not in fields and name != "allowed-locations":
        errors.append(f"{rel}: rule should test the resource type")
    for field in fields:
        if not FIELD_RE.match(field):
            errors.append(f"{rel}: field '{field}' is not a known alias form")
    for ref in PARAM_RE.findall(json.dumps(rule)):
        if ref not in params:
            errors.append(f"{rel}: rule uses undeclared parameter {ref}")
    return name


def check_initiative(path, names, errors):
    rel = path.relative_to(ROOT)
    doc = json.loads(path.read_text(encoding="utf-8"))
    refs = [d.get("policyDefinitionReferenceId") for d in (doc.get("properties") or {}).get("policyDefinitions") or []]
    for missing in sorted(set(names) - set(refs)):
        errors.append(f"{rel}: does not include {missing}")
    for extra in sorted(set(refs) - set(names)):
        errors.append(f"{rel}: references unknown definition {extra}")
    dupes = sorted({r for r in refs if refs.count(r) > 1})
    if dupes:
        errors.append(f"{rel}: duplicate references {dupes}")
    for d in doc["properties"]["policyDefinitions"]:
        if not d.get("policyDefinitionId", "").endswith(f"/policyDefinitions/{d.get('policyDefinitionReferenceId')}"):
            errors.append(f"{rel}: id and reference id differ for {d.get('policyDefinitionReferenceId')}")


def check_alert(path, known, errors):
    rel = path.relative_to(ROOT)
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    for key in ALERT_FIELDS:
        if doc.get(key) in (None, "", []):
            errors.append(f"{rel}: missing {key}")
    if doc.get("name") != path.stem:
        errors.append(f"{rel}: name must equal the file name")
    if doc.get("severity") not in (0, 1, 2, 3, 4):
        errors.append(f"{rel}: severity must be 0 to 4")
    if not DURATION_RE.match(str(doc.get("frequency", ""))):
        errors.append(f"{rel}: frequency must look like PT5M or PT1H")
    table = doc.get("table")
    if table not in TABLES:
        errors.append(f"{rel}: table must be one of {TABLES}")
    query = doc.get("query") or ""
    body = [ln for ln in query.splitlines() if ln.strip() and not ln.strip().startswith(("let ", "//", "\"", "]"))]
    if not body or body[0].strip() != table:
        errors.append(f"{rel}: first query statement should be the table {table}")
    if table == "AzureActivity" and "OperationNameValue" not in query:
        errors.append(f"{rel}: AzureActivity query should filter on OperationNameValue")
    if query.count("(") != query.count(")") or query.count("[") != query.count("]"):
        errors.append(f"{rel}: unbalanced brackets in query")
    for cid in doc.get("controls") or []:
        if cid not in known:
            errors.append(f"{rel}: unknown control {cid}")


def main():
    errors = []
    known = {c["id"] for c in load()}
    names = [n for n in (check_definition(p, known, errors) for p in sorted(DEFS.glob("*.json"))) if n]
    inits = sorted(INITS.glob("*.json"))
    if not inits:
        errors.append("policies/initiative: no initiative file")
    for path in inits:
        check_initiative(path, names, errors)
    alerts = sorted(ALERTS.glob("*.yaml"))
    for path in alerts:
        check_alert(path, known, errors)
    if errors:
        print("\n".join(errors))
        print(f"\n{len(errors)} problem(s) found.")
        sys.exit(1)
    print(f"Policies OK: {len(names)} definitions, {len(inits)} initiative, {len(alerts)} alert queries.")


if __name__ == "__main__":
    main()
