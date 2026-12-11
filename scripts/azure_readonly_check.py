#!/usr/bin/env python3
"""Read only hardening check for one Azure subscription.

Collects a snapshot with `az` list and show calls, then runs offline checks
against it. Nothing is created, changed, or deleted.

Roles that cover every call:
  - Reader on the subscription (resources, role assignments, policy, diagnostic settings)
  - Security Reader on the subscription (Defender plans and security contacts)
  - Directory read in Entra ID, which members have by default, so principal
    names and types resolve in role assignment output

Usage:
  python scripts/azure_readonly_check.py --subscription SUB_ID
  python scripts/azure_readonly_check.py --subscription SUB_ID --save snapshot.json
  python scripts/azure_readonly_check.py --snapshot snapshot.json --json

Exit code is the number of FAIL results (capped at 100).
A check reports SKIP when its data could not be read and WARN when the answer
needs a human, for example a setting that may be inherited or accepted.
"""
import argparse
import json
import subprocess
import sys

PASS, FAIL, WARN, SKIP = "PASS", "FAIL", "WARN", "SKIP"

PRIVILEGED_ROLES = {
    "Owner",
    "Contributor",
    "User Access Administrator",
    "Role Based Access Control Administrator",
}
ASSIGNMENT_ADMIN_ROLES = {"Owner", "User Access Administrator", "Role Based Access Control Administrator"}
INTERNET_SOURCES = {"*", "internet", "0.0.0.0/0", "any"}
ADMIN_PORTS = (22, 3389)
NSG_EXEMPT_SUBNETS = {
    "gatewaysubnet",
    "azurefirewallsubnet",
    "azurefirewallmanagementsubnet",
    "routeserversubnet",
    "azurebastionsubnet",
}
DEFENDER_PLANS = ("VirtualMachines", "StorageAccounts", "KeyVaults", "Arm", "SqlServers", "Containers")
ACTIVITY_CATEGORIES = ("Administrative", "Security", "Policy", "Alert")

LIST_COMMANDS = {
    "account": ["account", "show"],
    "role_assignments": ["role", "assignment", "list", "--all", "--include-inherited"],
    "custom_roles": ["role", "definition", "list", "--custom-role-only", "true", "--scope", "/subscriptions/{sub}"],
    "policy_assignments": ["policy", "assignment", "list", "--disable-scope-strict-match"],
    "policy_exemptions": ["policy", "exemption", "list", "--disable-scope-strict-match"],
    "activity_log_settings": ["monitor", "diagnostic-settings", "subscription", "list"],
    "nsgs": ["network", "nsg", "list"],
    "nics": ["network", "nic", "list"],
    "vnets": ["network", "vnet", "list"],
    "storage_accounts": ["storage", "account", "list"],
    "cosmos_accounts": ["cosmosdb", "list"],
    "vms": ["vm", "list"],
    "aks_clusters": ["aks", "list"],
    "registries": ["acr", "list"],
    "web_apps": ["webapp", "list"],
    "defender_pricings": ["security", "pricing", "list"],
    "security_contacts": ["security", "contact", "list"],
}


# Collection

def az(args, sub):
    cmd = ["az"] + [a.replace("{sub}", sub) for a in args] + ["--subscription", sub, "-o", "json"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else f"exit {proc.returncode}")
    return json.loads(proc.stdout or "null")


def collect(sub):
    snap = {"subscription_id": sub, "errors": {}}
    for key, args in LIST_COMMANDS.items():
        try:
            snap[key] = az(args, sub)
        except (RuntimeError, ValueError) as exc:
            snap[key] = None
            snap["errors"][key] = str(exc)

    # Key Vault list output can omit properties, so show each vault.
    try:
        vaults = []
        for v in az(["keyvault", "list", "--resource-type", "vault"], sub) or []:
            vaults.append(az(["keyvault", "show", "--name", v["name"]], sub))
        snap["key_vaults"] = vaults
    except (RuntimeError, ValueError, KeyError) as exc:
        snap["key_vaults"] = None
        snap["errors"]["key_vaults"] = str(exc)

    # SQL servers with their firewall rules.
    try:
        servers = az(["sql", "server", "list"], sub) or []
        for s in servers:
            try:
                s["firewallRules"] = az(
                    ["sql", "server", "firewall-rule", "list", "-g", s["resourceGroup"], "-s", s["name"]], sub
                )
            except (RuntimeError, ValueError):
                s["firewallRules"] = None
        snap["sql_servers"] = servers
    except (RuntimeError, ValueError) as exc:
        snap["sql_servers"] = None
        snap["errors"]["sql_servers"] = str(exc)
    return snap


# Helpers

def as_list(value):
    """Some az commands return a list, some wrap it in {"value": [...]}."""
    if value is None:
        return None
    if isinstance(value, dict) and "value" in value:
        return value["value"] or []
    return value


def props(resource):
    """Key Vault show nests settings under properties. Accept both shapes."""
    return resource.get("properties") or resource


def at_or_above_subscription(scope, sub):
    scope = (scope or "").rstrip("/").lower()
    return (
        scope == ""
        or scope.startswith("/providers/microsoft.management/managementgroups/")
        or scope == f"/subscriptions/{sub}".lower()
    )


def port_covers(spec, port):
    spec = str(spec).strip()
    if spec in ("*", ""):
        return True
    if "-" in spec:
        low, high = spec.split("-", 1)
        return int(low) <= port <= int(high)
    return spec.isdigit() and int(spec) == port


def rule_ports(rule):
    ports = list(rule.get("destinationPortRanges") or [])
    if rule.get("destinationPortRange"):
        ports.append(rule["destinationPortRange"])
    return ports or ["*"]


def rule_sources(rule):
    sources = list(rule.get("sourceAddressPrefixes") or [])
    if rule.get("sourceAddressPrefix"):
        sources.append(rule["sourceAddressPrefix"])
    return sources


def names(items):
    return ", ".join(items)


def result(bad, ok_detail):
    return (FAIL, names(bad)) if bad else (PASS, ok_detail)


# Checks. Each returns (status, detail).

def check_policy_assignments(snap, opts):
    assignments = as_list(snap["policy_assignments"])
    if not assignments:
        return FAIL, "no policy assignments apply to this subscription"
    off = [a.get("displayName") or a.get("name") for a in assignments if a.get("enforcementMode") == "DoNotEnforce"]
    if off:
        return WARN, f"{len(assignments)} assignments, not enforced: {names(off)}"
    return PASS, f"{len(assignments)} assignments, all enforced"


def check_policy_exemption_expiry(snap, opts):
    bad = [e.get("name", "?") for e in as_list(snap["policy_exemptions"]) if not e.get("expiresOn")]
    return result(bad and [f"no expiry: {names(bad)}"], "every exemption has an expiry")


def check_owner_count(snap, opts):
    sub = snap["subscription_id"]
    owners = sorted({
        a.get("principalName") or a.get("principalId")
        for a in as_list(snap["role_assignments"])
        if a.get("roleDefinitionName") == "Owner" and at_or_above_subscription(a.get("scope"), sub)
    })
    if len(owners) > opts.max_owners:
        return FAIL, f"{len(owners)} Owners (max {opts.max_owners}): {names(owners)}"
    return PASS, f"{len(owners)} Owners"


def check_privileged_direct_users(snap, opts):
    bad = sorted({
        f"{a.get('principalName') or a.get('principalId')} ({a.get('roleDefinitionName')})"
        for a in as_list(snap["role_assignments"])
        if a.get("roleDefinitionName") in PRIVILEGED_ROLES
        and a.get("principalType") == "User"
        and a.get("principalId") not in opts.break_glass
    })
    return result(bad and [f"active user assignments: {names(bad)}"], "privileged roles held by groups or PIM only")


def check_guest_privileged(snap, opts):
    bad = sorted({
        f"{a.get('principalName')} ({a.get('roleDefinitionName')})"
        for a in as_list(snap["role_assignments"])
        if a.get("roleDefinitionName") in PRIVILEGED_ROLES and "#ext#" in (a.get("principalName") or "").lower()
    })
    return result(bad, "no guests with privileged roles")


def check_custom_role_wildcards(snap, opts):
    bad = []
    for role in as_list(snap["custom_roles"]):
        actions = [act for perm in role.get("permissions") or [] for act in perm.get("actions") or []]
        risky = [act for act in actions if act == "*" or act.lower().startswith("microsoft.authorization/")
                 and (act.endswith("*") or act.lower().endswith("/write"))]
        if risky:
            bad.append(f"{role.get('roleName')}: {', '.join(risky)}")
    return result(bad, "no custom role grants wildcard or authorization write actions")


def check_sp_privileged(snap, opts):
    sub = snap["subscription_id"]
    bad = sorted({
        f"{a.get('principalName') or a.get('principalId')} ({a.get('roleDefinitionName')})"
        for a in as_list(snap["role_assignments"])
        if a.get("roleDefinitionName") in ASSIGNMENT_ADMIN_ROLES
        and a.get("principalType") in ("ServicePrincipal", "MSI")
        and at_or_above_subscription(a.get("scope"), sub)
        and a.get("principalId") not in opts.allow_sp
    })
    return result(bad, "no unapproved service principal holds Owner or assignment admin roles")


def check_orphaned_assignments(snap, opts):
    assignments = as_list(snap["role_assignments"])
    unknown = sorted({f"{a.get('principalId')} ({a.get('roleDefinitionName')})"
                      for a in assignments if a.get("principalType") == "Unknown"})
    if unknown:
        return FAIL, f"deleted principals: {names(unknown)}"
    unresolved = sorted({a.get("principalId") for a in assignments if not a.get("principalName")})
    if unresolved:
        return WARN, f"names did not resolve (check directory read): {names(unresolved)}"
    return PASS, "no orphaned assignments"


def check_activity_log_export(snap, opts):
    settings = as_list(snap["activity_log_settings"])
    best = []
    for s in settings:
        if not s.get("workspaceId"):
            continue
        enabled = {log.get("category") for log in s.get("logs") or [] if log.get("enabled")}
        missing = [c for c in ACTIVITY_CATEGORIES if c not in enabled]
        if not missing:
            return PASS, f"exported to workspace by {s.get('name')}"
        best.append(f"{s.get('name')} missing {', '.join(missing)}")
    if best:
        return FAIL, names(best)
    return FAIL, "no subscription diagnostic setting sends the Activity Log to a workspace"


def check_nsg_admin_ports(snap, opts):
    bad = []
    for nsg in as_list(snap["nsgs"]):
        for rule in nsg.get("securityRules") or []:
            if rule.get("access") != "Allow" or rule.get("direction") != "Inbound":
                continue
            if not any(s.lower() in INTERNET_SOURCES for s in rule_sources(rule)):
                continue
            if any(port_covers(spec, port) for spec in rule_ports(rule) for port in ADMIN_PORTS):
                bad.append(f"{nsg.get('name')}/{rule.get('name')}")
    return result(bad and [f"SSH or RDP open to the internet: {names(bad)}"], "no NSG opens SSH or RDP to the internet")


def check_nic_public_ip(snap, opts):
    bad = sorted({
        nic.get("name")
        for nic in as_list(snap["nics"])
        for cfg in nic.get("ipConfigurations") or []
        if cfg.get("publicIPAddress")
    })
    return result(bad and [f"public IP on NIC: {names(bad)}"], "no NIC has a public IP")


def check_subnet_nsg(snap, opts):
    bad = [
        f"{vnet.get('name')}/{subnet.get('name')}"
        for vnet in as_list(snap["vnets"])
        for subnet in vnet.get("subnets") or []
        if (subnet.get("name") or "").lower() not in NSG_EXEMPT_SUBNETS and not subnet.get("networkSecurityGroup")
    ]
    return result(bad and [f"no NSG: {names(bad)}"], "every eligible subnet has an NSG")


def check_storage_public_blob(snap, opts):
    bad = [s.get("name") for s in as_list(snap["storage_accounts"]) if s.get("allowBlobPublicAccess") is not False]
    return result(bad and [f"anonymous blob access allowed: {names(bad)}"], "anonymous blob access off everywhere")


def check_storage_tls(snap, opts):
    bad = []
    for s in as_list(snap["storage_accounts"]):
        if s.get("enableHttpsTrafficOnly") is not True:
            bad.append(f"{s.get('name')}:http allowed")
        if s.get("minimumTlsVersion") not in ("TLS1_2", "TLS1_3"):
            bad.append(f"{s.get('name')}:min TLS {s.get('minimumTlsVersion')}")
    return result(bad, "HTTPS only and TLS 1.2 or later everywhere")


def check_storage_shared_key(snap, opts):
    bad = [s.get("name") for s in as_list(snap["storage_accounts"]) if s.get("allowSharedKeyAccess") is not False]
    return result(bad and [f"shared key allowed: {names(bad)}"], "shared key authorization off everywhere")


def check_storage_network(snap, opts):
    bad = [
        s.get("name")
        for s in as_list(snap["storage_accounts"])
        if s.get("publicNetworkAccess") != "Disabled"
        and ((s.get("networkRuleSet") or {}).get("defaultAction") or "Allow") == "Allow"
    ]
    return result(bad and [f"reachable from any network: {names(bad)}"], "storage networks restricted")


def check_kv_rbac_purge(snap, opts):
    bad = []
    for v in as_list(snap["key_vaults"]):
        p = props(v)
        if p.get("enableRbacAuthorization") is not True:
            bad.append(f"{v.get('name')}:access policies")
        if p.get("enablePurgeProtection") is not True:
            bad.append(f"{v.get('name')}:no purge protection")
    return result(bad, "RBAC and purge protection on every vault")


def check_kv_network(snap, opts):
    bad = [
        v.get("name")
        for v in as_list(snap["key_vaults"])
        if props(v).get("publicNetworkAccess") != "Disabled"
        and ((props(v).get("networkAcls") or {}).get("defaultAction") or "Allow") == "Allow"
    ]
    return result(bad and [f"reachable from any network: {names(bad)}"], "vault networks restricted")


def check_sql_network(snap, opts):
    bad, warn = [], []
    for s in as_list(snap["sql_servers"]):
        if s.get("publicNetworkAccess") == "Disabled":
            continue
        rules = s.get("firewallRules")
        if rules is None:
            warn.append(f"{s.get('name')}:firewall rules not readable")
            continue
        for r in rules:
            start, end = r.get("startIpAddress"), r.get("endIpAddress")
            if start == "0.0.0.0" and end == "255.255.255.255":
                bad.append(f"{s.get('name')}:allow all ({r.get('name')})")
            elif start == "0.0.0.0" and end == "0.0.0.0":
                bad.append(f"{s.get('name')}:allow Azure services ({r.get('name')})")
        if not any(b.startswith(f"{s.get('name')}:") for b in bad):
            warn.append(f"{s.get('name')}:public network enabled with {len(rules)} rule(s)")
    if bad:
        return FAIL, names(bad + warn)
    if warn:
        return WARN, names(warn)
    return PASS, "no SQL server reachable from public networks"


def check_sql_tls_entra(snap, opts):
    bad = []
    for s in as_list(snap["sql_servers"]):
        if s.get("minimalTlsVersion") not in ("1.2", "1.3"):
            bad.append(f"{s.get('name')}:min TLS {s.get('minimalTlsVersion')}")
        if (s.get("administrators") or {}).get("azureAdOnlyAuthentication") is not True:
            bad.append(f"{s.get('name')}:SQL authentication allowed")
    return result(bad, "TLS 1.2 and Entra only authentication on every server")


def check_cosmos_local_auth(snap, opts):
    bad = [c.get("name") for c in as_list(snap["cosmos_accounts"]) if c.get("disableLocalAuth") is not True]
    return result(bad and [f"key auth enabled: {names(bad)}"], "key auth off on every Cosmos DB account")


def check_vm_trusted_launch(snap, opts):
    bad = []
    for vm in as_list(snap["vms"]):
        sec = vm.get("securityProfile") or {}
        kind = sec.get("securityType")
        if kind not in ("TrustedLaunch", "ConfidentialVM"):
            bad.append(f"{vm.get('name')}:standard security")
            continue
        uefi = sec.get("uefiSettings") or {}
        if uefi.get("secureBootEnabled") is not True or uefi.get("vTpmEnabled") is not True:
            bad.append(f"{vm.get('name')}:secure boot or vTPM off")
    return result(bad, "every VM uses Trusted Launch with Secure Boot and vTPM")


def check_aks_local_accounts(snap, opts):
    bad = []
    for c in as_list(snap["aks_clusters"]):
        if c.get("disableLocalAccounts") is not True:
            bad.append(f"{c.get('name')}:local accounts on")
        if (c.get("aadProfile") or {}).get("enableAzureRbac") is not True:
            bad.append(f"{c.get('name')}:no Azure RBAC")
    return result(bad, "local accounts off and Azure RBAC on every cluster")


def check_aks_api_exposure(snap, opts):
    bad = []
    for c in as_list(snap["aks_clusters"]):
        api = c.get("apiServerAccessProfile") or {}
        if api.get("enablePrivateCluster") is not True and not api.get("authorizedIpRanges"):
            bad.append(c.get("name"))
    return result(bad and [f"API server open to the internet: {names(bad)}"], "API servers private or IP restricted")


def check_acr_admin_user(snap, opts):
    bad = [r.get("name") for r in as_list(snap["registries"]) if r.get("adminUserEnabled") is not False]
    return result(bad and [f"admin user enabled: {names(bad)}"], "admin user off on every registry")


def check_webapp_https(snap, opts):
    bad = [w.get("name") for w in as_list(snap["web_apps"]) if w.get("httpsOnly") is not True]
    return result(bad and [f"HTTP allowed: {names(bad)}"], "HTTPS only on every app")


def check_defender_plans(snap, opts):
    tiers = {p.get("name"): p.get("pricingTier") for p in as_list(snap["defender_pricings"])}
    bad = [plan for plan in DEFENDER_PLANS if tiers.get(plan) != "Standard"]
    return result(bad and [f"not on Standard: {names(bad)}"], "required Defender plans on")


def check_security_contact(snap, opts):
    for c in as_list(snap["security_contacts"]):
        email = c.get("emails") or c.get("email")
        notif = c.get("alertNotifications")
        state = notif.get("state") if isinstance(notif, dict) else notif
        if email and state == "On":
            return PASS, "security contact with alert notifications on"
    return FAIL, "no security contact with an email and alert notifications on"


CHECKS = {
    # name: (control id, function, snapshot keys it needs)
    "policy_assignments": ("AZ-GOV-04", check_policy_assignments, ("policy_assignments",)),
    "policy_exemption_expiry": ("AZ-GOV-08", check_policy_exemption_expiry, ("policy_exemptions",)),
    "owner_count": ("AZ-IAM-01", check_owner_count, ("role_assignments",)),
    "privileged_direct_users": ("AZ-IAM-02", check_privileged_direct_users, ("role_assignments",)),
    "guest_privileged": ("AZ-IAM-03", check_guest_privileged, ("role_assignments",)),
    "custom_role_wildcards": ("AZ-IAM-04", check_custom_role_wildcards, ("custom_roles",)),
    "sp_privileged": ("AZ-IAM-08", check_sp_privileged, ("role_assignments",)),
    "orphaned_assignments": ("AZ-IAM-09", check_orphaned_assignments, ("role_assignments",)),
    "activity_log_export": ("AZ-LOG-01", check_activity_log_export, ("activity_log_settings",)),
    "nsg_admin_ports": ("AZ-NET-01", check_nsg_admin_ports, ("nsgs",)),
    "nic_public_ip": ("AZ-NET-02", check_nic_public_ip, ("nics",)),
    "subnet_nsg": ("AZ-NET-05", check_subnet_nsg, ("vnets",)),
    "storage_public_blob": ("AZ-DATA-01", check_storage_public_blob, ("storage_accounts",)),
    "storage_tls": ("AZ-DATA-02", check_storage_tls, ("storage_accounts",)),
    "storage_shared_key": ("AZ-DATA-03", check_storage_shared_key, ("storage_accounts",)),
    "storage_network": ("AZ-DATA-04", check_storage_network, ("storage_accounts",)),
    "kv_rbac_purge": ("AZ-DATA-05", check_kv_rbac_purge, ("key_vaults",)),
    "kv_network": ("AZ-DATA-06", check_kv_network, ("key_vaults",)),
    "sql_network": ("AZ-DATA-07", check_sql_network, ("sql_servers",)),
    "sql_tls_entra": ("AZ-DATA-08", check_sql_tls_entra, ("sql_servers",)),
    "cosmos_local_auth": ("AZ-DATA-09", check_cosmos_local_auth, ("cosmos_accounts",)),
    "vm_trusted_launch": ("AZ-COMP-01", check_vm_trusted_launch, ("vms",)),
    "aks_local_accounts": ("AZ-COMP-04", check_aks_local_accounts, ("aks_clusters",)),
    "aks_api_exposure": ("AZ-COMP-05", check_aks_api_exposure, ("aks_clusters",)),
    "acr_admin_user": ("AZ-COMP-07", check_acr_admin_user, ("registries",)),
    "webapp_https": ("AZ-COMP-08", check_webapp_https, ("web_apps",)),
    "defender_plans": ("AZ-DET-01", check_defender_plans, ("defender_pricings",)),
    "security_contact": ("AZ-DET-02", check_security_contact, ("security_contacts",)),
}


class Options:
    def __init__(self, break_glass=(), allow_sp=(), max_owners=3):
        self.break_glass = set(break_glass)
        self.allow_sp = set(allow_sp)
        self.max_owners = max_owners


def run(snap, opts=None):
    opts = opts or Options()
    out = []
    for name, (cid, func, keys) in CHECKS.items():
        missing = [k for k in keys if snap.get(k) is None]
        if missing:
            reason = "; ".join(f"{k}: {(snap.get('errors') or {}).get(k, 'not collected')}" for k in missing)
            out.append((SKIP, cid, name, f"could not read {reason}"))
            continue
        status, detail = func(snap, opts)
        out.append((status, cid, name, detail))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--subscription", help="subscription id to collect from with az")
    src.add_argument("--snapshot", help="run offline against a saved snapshot")
    ap.add_argument("--save", help="write the collected snapshot to this file")
    ap.add_argument("--json", action="store_true", help="print results as JSON")
    ap.add_argument("--break-glass", action="append", default=[], metavar="OBJECT_ID",
                    help="break glass user object id, excluded from AZ-IAM-02 (repeatable)")
    ap.add_argument("--allow-sp", action="append", default=[], metavar="OBJECT_ID",
                    help="approved IaC service principal object id for AZ-IAM-08 (repeatable)")
    ap.add_argument("--max-owners", type=int, default=3)
    args = ap.parse_args(argv)

    if args.snapshot:
        with open(args.snapshot, encoding="utf-8") as fh:
            snap = json.load(fh)
    else:
        snap = collect(args.subscription)
    if args.save:
        with open(args.save, "w", encoding="utf-8") as fh:
            json.dump(snap, fh, indent=2)

    results = run(snap, Options(args.break_glass, args.allow_sp, args.max_owners))
    if args.json:
        print(json.dumps([{"status": s, "control": c, "check": n, "detail": d} for s, c, n, d in results], indent=2))
    else:
        label = (snap.get("account") or {}).get("name") or snap.get("subscription_id")
        print(f"Subscription {label}\n")
        for status, cid, _, detail in results:
            print(f"{status:<5} {cid:<12} {detail}")
        counts = {s: sum(1 for r in results if r[0] == s) for s in (PASS, FAIL, WARN, SKIP)}
        print("\n" + "  ".join(f"{k} {v}" for k, v in counts.items()))
    return min(sum(1 for r in results if r[0] == FAIL), 100)


if __name__ == "__main__":
    sys.exit(main())
