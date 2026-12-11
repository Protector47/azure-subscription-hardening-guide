import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import azure_readonly_check as a  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
GOOD_OPTS = a.Options(
    break_glass=["22222222-2222-2222-2222-222222222222"],
    allow_sp=["55555555-5555-5555-5555-555555555555"],
)


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def results(snap, opts=None):
    return {name: (status, detail) for status, _, name, detail in a.run(snap, opts)}


def test_good_subscription_passes_everything():
    out = results(load("good-subscription.json"), GOOD_OPTS)
    assert {s for s, _ in out.values()} == {a.PASS}, out


def test_bad_subscription_fails_everything_except_unenforced_policy():
    out = results(load("bad-subscription.json"))
    assert out.pop("policy_assignments")[0] == a.WARN
    assert {s for s, _ in out.values()} == {a.FAIL}, {k: v for k, v in out.items() if v[0] != a.FAIL}


def test_every_check_maps_to_a_distinct_control():
    ids = [cid for cid, _, _ in a.CHECKS.values()]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("key", [
    "role_assignments", "nsgs", "storage_accounts", "key_vaults", "sql_servers", "defender_pricings",
])
def test_unreadable_inputs_skip_instead_of_crash(key):
    snap = load("bad-subscription.json")
    snap[key] = None
    snap["errors"][key] = "AuthorizationFailed"
    for status, _, name, detail in a.run(snap):
        if key in a.CHECKS[name][2]:
            assert status == a.SKIP and "AuthorizationFailed" in detail, name


def test_empty_subscription_passes_resource_checks():
    snap = load("good-subscription.json")
    for key in ("nsgs", "nics", "vnets", "storage_accounts", "key_vaults", "sql_servers",
                "cosmos_accounts", "vms", "aks_clusters", "registries", "web_apps"):
        snap[key] = []
    out = results(snap, GOOD_OPTS)
    assert {s for s, _ in out.values()} == {a.PASS}


def test_break_glass_is_excluded_only_from_direct_user_check():
    snap = load("good-subscription.json")
    assert results(snap)["privileged_direct_users"][0] == a.FAIL
    assert results(snap, GOOD_OPTS)["privileged_direct_users"][0] == a.PASS


def test_owner_limit_is_configurable():
    snap = load("good-subscription.json")
    assert results(snap, a.Options(max_owners=2))["owner_count"][0] == a.FAIL


def test_resource_scope_owner_is_not_counted():
    snap = load("good-subscription.json")
    snap["role_assignments"].append({
        "principalName": "grp-orders-rg-owners", "principalId": "x", "principalType": "Group",
        "roleDefinitionName": "Owner",
        "scope": f"/subscriptions/{snap['subscription_id']}/resourceGroups/rg-orders",
    })
    assert results(snap, GOOD_OPTS)["owner_count"][0] == a.PASS


@pytest.mark.parametrize("spec,port,expected", [
    ("*", 22, True), ("22", 22, True), ("3389", 3389, True), ("20-25", 22, True),
    ("443", 22, False), ("1024-65535", 3389, True), ("1024-2000", 22, False), ("0-65535", 22, True),
])
def test_port_matching(spec, port, expected):
    assert a.port_covers(spec, port) is expected


@pytest.mark.parametrize("source,flagged", [
    ("*", True), ("Internet", True), ("0.0.0.0/0", True), ("10.0.0.0/8", False), ("AzureLoadBalancer", False),
])
def test_nsg_sources(source, flagged):
    snap = load("good-subscription.json")
    snap["nsgs"] = [{"name": "nsg", "securityRules": [
        {"name": "r", "access": "Allow", "direction": "Inbound", "sourceAddressPrefix": source, "destinationPortRange": "22"}]}]
    status, _ = results(snap, GOOD_OPTS)["nsg_admin_ports"]
    assert (status == a.FAIL) is flagged


def test_deny_rules_and_outbound_rules_are_ignored():
    snap = load("good-subscription.json")
    snap["nsgs"] = [{"name": "nsg", "securityRules": [
        {"name": "deny", "access": "Deny", "direction": "Inbound", "sourceAddressPrefix": "*", "destinationPortRange": "22"},
        {"name": "out", "access": "Allow", "direction": "Outbound", "sourceAddressPrefix": "*", "destinationPortRange": "3389"}]}]
    assert results(snap, GOOD_OPTS)["nsg_admin_ports"][0] == a.PASS


def test_sql_public_with_narrow_rules_warns():
    snap = load("good-subscription.json")
    snap["sql_servers"][0]["publicNetworkAccess"] = "Enabled"
    snap["sql_servers"][0]["firewallRules"] = [
        {"name": "office", "startIpAddress": "203.0.113.10", "endIpAddress": "203.0.113.10"}]
    assert results(snap, GOOD_OPTS)["sql_network"][0] == a.WARN


def test_wrapped_and_plain_list_shapes_both_work():
    snap = load("good-subscription.json")
    snap["defender_pricings"] = snap["defender_pricings"]["value"]
    snap["activity_log_settings"] = snap["activity_log_settings"]["value"]
    out = results(snap, GOOD_OPTS)
    assert out["defender_plans"][0] == a.PASS and out["activity_log_export"][0] == a.PASS


def test_legacy_security_contact_shape():
    snap = load("good-subscription.json")
    snap["security_contacts"] = [{"email": "secops@example.com", "alertNotifications": "On"}]
    assert results(snap, GOOD_OPTS)["security_contact"][0] == a.PASS


def test_exit_code_counts_failures(capsys):
    code = a.main(["--snapshot", str(FIXTURES / "bad-subscription.json")])
    assert code == 27
    assert "FAIL  AZ-NET-01" in capsys.readouterr().out


def test_json_output(capsys):
    a.main(["--snapshot", str(FIXTURES / "good-subscription.json"), "--json",
            "--break-glass", "22222222-2222-2222-2222-222222222222",
            "--allow-sp", "55555555-5555-5555-5555-555555555555"])
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == len(a.CHECKS) and all(r["status"] == "PASS" for r in rows)
