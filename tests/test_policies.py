"""Evaluate a few policy rules against sample resources with a small evaluator.

This is not the Azure Policy engine. It covers the operators used in this repo
(allOf, anyOf, not, equals, notEquals, in, notIn, exists, notLike '*', count)
so a typo in a rule shows up as a wrong decision here.
"""
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEFS = ROOT / "policies" / "definitions"


def rule(name):
    return json.loads((DEFS / f"{name}.json").read_text(encoding="utf-8"))["properties"]["policyRule"]["if"]


def lookup(resource, field):
    if field == "type":
        return resource.get("type")
    if field == "location":
        return resource.get("location")
    if field.startswith("tags['"):
        return (resource.get("tags") or {}).get(field[6:-2])
    prop = field.split("/")[-1].split(".")[-1]
    return resource.get(prop)


def norm(value):
    return str(value).lower() if value is not None else None


def ev(cond, res):
    if "allOf" in cond:
        return all(ev(c, res) for c in cond["allOf"])
    if "anyOf" in cond:
        return any(ev(c, res) for c in cond["anyOf"])
    if "not" in cond:
        return not ev(cond["not"], res)
    if "count" in cond:
        items = lookup(res, cond["count"]["field"].replace("[*]", "")) or []
        where = cond["count"]["where"]
        n = sum(1 for i in items if norm(i) in [norm(v) for v in where["in"]])
        return n > cond["greater"]
    value = lookup(res, cond["field"].replace("[*]", ""))
    if "exists" in cond:
        return (value is not None) == (cond["exists"] == "true")
    if "equals" in cond:
        return norm(value) == norm(cond["equals"])
    if "notEquals" in cond:
        return norm(value) != norm(cond["notEquals"])
    if "in" in cond:
        return norm(value) in [norm(v) for v in cond["in"]]
    if "notIn" in cond:
        allowed = cond["notIn"]
        if isinstance(allowed, str):
            allowed = res["_params"][allowed.split("'")[1]]
        return norm(value) not in [norm(v) for v in allowed]
    if "notLike" in cond:
        return value is None
    raise AssertionError(f"operator not handled: {cond}")


ST = "Microsoft.Storage/storageAccounts"


@pytest.mark.parametrize("name,resource,noncompliant", [
    ("storage-deny-anonymous-blob", {"type": ST, "allowBlobPublicAccess": True}, True),
    ("storage-deny-anonymous-blob", {"type": ST}, True),
    ("storage-deny-anonymous-blob", {"type": ST, "allowBlobPublicAccess": False}, False),
    ("storage-https-tls12", {"type": ST, "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2"}, False),
    ("storage-https-tls12", {"type": ST, "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_0"}, True),
    ("storage-https-tls12", {"type": ST, "supportsHttpsTrafficOnly": False, "minimumTlsVersion": "TLS1_2"}, True),
    ("storage-disable-shared-key", {"type": ST, "allowSharedKeyAccess": False}, False),
    ("storage-disable-shared-key", {"type": ST}, True),
    ("keyvault-rbac-purge-protection", {"type": "Microsoft.KeyVault/vaults", "enableRbacAuthorization": True, "enablePurgeProtection": True}, False),
    ("keyvault-rbac-purge-protection", {"type": "Microsoft.KeyVault/vaults", "enableRbacAuthorization": True}, True),
    ("sql-min-tls12", {"type": "Microsoft.Sql/servers", "minimalTlsVersion": "1.2"}, False),
    ("sql-min-tls12", {"type": "Microsoft.Sql/servers", "minimalTlsVersion": "None"}, True),
    ("acr-disable-admin-user", {"type": "Microsoft.ContainerRegistry/registries", "adminUserEnabled": True}, True),
    ("acr-disable-admin-user", {"type": "Microsoft.ContainerRegistry/registries", "adminUserEnabled": False}, False),
    ("appservice-https-only", {"type": "Microsoft.Web/sites", "httpsOnly": False}, True),
    ("nic-deny-public-ip", {"type": "Microsoft.Network/networkInterfaces", "id": "pip-1"}, True),
    ("nic-deny-public-ip", {"type": "Microsoft.Network/networkInterfaces"}, False),
    ("require-rg-tags", {"type": "Microsoft.Resources/subscriptions/resourceGroups", "tags": {"owner": "team-a"}}, True),
    ("require-rg-tags", {"type": "Microsoft.Resources/subscriptions/resourceGroups", "tags": {"owner": "a", "dataClassification": "internal"}}, False),
    ("storage-deny-anonymous-blob", {"type": "Microsoft.KeyVault/vaults", "allowBlobPublicAccess": True}, False),
])
def test_rule_decisions(name, resource, noncompliant):
    assert ev(rule(name), resource) is noncompliant


NSG = "Microsoft.Network/networkSecurityGroups/securityRules"


@pytest.mark.parametrize("resource,noncompliant", [
    ({"type": NSG, "access": "Allow", "direction": "Inbound", "sourceAddressPrefix": "Internet", "destinationPortRange": "3389"}, True),
    ({"type": NSG, "access": "Allow", "direction": "Inbound", "sourceAddressPrefix": "*", "destinationPortRanges": ["443", "22"]}, True),
    ({"type": NSG, "access": "Allow", "direction": "Inbound", "sourceAddressPrefixes": ["0.0.0.0/0"], "destinationPortRange": "*"}, True),
    ({"type": NSG, "access": "Allow", "direction": "Inbound", "sourceAddressPrefix": "10.0.2.0/26", "destinationPortRange": "22"}, False),
    ({"type": NSG, "access": "Deny", "direction": "Inbound", "sourceAddressPrefix": "*", "destinationPortRange": "22"}, False),
    ({"type": NSG, "access": "Allow", "direction": "Inbound", "sourceAddressPrefix": "Internet", "destinationPortRange": "443"}, False),
])
def test_nsg_rule(resource, noncompliant):
    assert ev(rule("nsg-deny-internet-admin-ports"), resource) is noncompliant


def test_allowed_locations_uses_parameter_and_skips_global():
    cond = rule("allowed-locations")
    params = {"listOfAllowedLocations": ["uaenorth"]}
    assert ev(cond, {"location": "eastus", "_params": params}) is True
    assert ev(cond, {"location": "uaenorth", "_params": params}) is False
    assert ev(cond, {"location": "global", "_params": params}) is False
