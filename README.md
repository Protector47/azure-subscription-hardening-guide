<p align="center">
  <img src="assets/banner.svg" alt="Azure Subscription Hardening Guide" width="100%">
</p>

# Azure Subscription Hardening Guide

[![CI](https://github.com/Protector47/azure-subscription-hardening-guide/actions/workflows/ci.yml/badge.svg)](https://github.com/Protector47/azure-subscription-hardening-guide/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Hardening notes for teams that own Azure subscriptions. Management groups and policy first, then RBAC, logging, network, data services, and compute, with a command to prove each control.

The Azure incidents I review rarely need anything clever. A user with standing Owner gets phished. A storage account key sits in a repo. A SQL server has the "allow Azure services" rule, so any Azure tenant can reach it. An NSG allows RDP from anywhere "just for the migration". Someone deletes the Activity Log diagnostic setting and nobody notices for a month. This repo is the list of controls that close those paths and the evidence to collect for each.

What you get:

- **58 controls** in a machine readable catalog ([controls/controls.yaml](controls/controls.yaml)), each with severity, scope (tenant or every subscription), and a verify step.
- **Seven guides** with az CLI checks, fix commands, and rollout notes that come from breaking things in production.
- **16 Azure Policy definitions and a baseline initiative** in [policies/](policies/), with a deploy script that prints the az commands before running them.
- **12 KQL alert queries** for AzureActivity and Entra audit logs, in [examples/alerts/](examples/alerts/).
- **A read only check script** ([scripts/azure_readonly_check.py](scripts/azure_readonly_check.py)) with 28 checks that report PASS, FAIL, WARN, or SKIP per control for one subscription, tested against fixtures in CI.
- **Templates** for subscription vending, policy exemptions, a leaked credential runbook, and quarterly verification.

It is for owners of the tenant and subscriptions. Nothing here scans or touches subscriptions you do not control.

## Guides

| Guide | Covers |
| --- | --- |
| [01-governance-and-policy.md](docs/01-governance-and-policy.md) | Management group layout, root scope and elevate access, hierarchy settings, baseline initiative rollout, locations, tags, locks, exemptions |
| [02-identity-and-access.md](docs/02-identity-and-access.md) | Owner count, PIM for privileged roles, guests, custom roles, conditional RBAC delegation, managed identities, CI federation, privileged service principals, orphaned assignments, access reviews |
| [03-logging.md](docs/03-logging.md) | Activity Log export, per table retention, immutable archive, resource diagnostic settings, Entra logs, VNet flow logs, who can change logs |
| [04-network.md](docs/04-network.md) | SSH and RDP exposure, public IPs, private DNS, forced egress, subnet NSGs, WAF, DDoS, App Service inbound |
| [05-data-protection.md](docs/05-data-protection.md) | Anonymous blob access, TLS, shared key, storage and Key Vault networks, Key Vault RBAC and purge protection, SQL firewall and Entra only auth, Cosmos DB local auth, backups, CMK |
| [06-compute-aks-appservice.md](docs/06-compute-aks-appservice.md) | Trusted Launch, Entra VM sign in, patching, AKS local accounts and API exposure, workload identity, ACR admin user, App Service TLS and FTP |
| [07-detection-and-response.md](docs/07-detection-and-response.md) | Defender plans, security contact, alert deployment, continuous export, leaked credential runbook, quarterly verification |
| [control-index.md](docs/control-index.md) | Every control in one table, generated from the catalog |

## Where to start

If you only get through part of this, do it in this order. These close the paths I see used most.

1. **Activity Log export to a central workspace** and the `diagnostic-setting-removed` alert (AZ-LOG-01, AZ-DET-03). Without it you cannot investigate anything else.
2. **Three or fewer standing Owners, privileged roles through PIM, no guest admins** (AZ-IAM-01, AZ-IAM-02, AZ-IAM-03).
3. **No SSH or RDP from the internet, no public IPs on VMs** (AZ-NET-01, AZ-NET-02).
4. **Anonymous blob access off, SQL allow all and allow Azure services rules removed** (AZ-DATA-01, AZ-DATA-07).
5. **Key Vault on RBAC with purge protection** (AZ-DATA-05).
6. **CI on federated credentials with pinned subjects, no service principal with Owner** (AZ-IAM-07, AZ-IAM-08).
7. **Defender plans on production subscriptions** (AZ-DET-01).

## Run the subscription check

Needs `az` signed in as a principal with Reader and Security Reader on the subscription. The script docstring lists what each part needs.

```bash
python scripts/azure_readonly_check.py --subscription "$SUB_ID" \
  --break-glass "$BREAK_GLASS_OBJECT_ID" --allow-sp "$IAC_OBJECT_ID"
```

```text
Subscription example-legacy-app

WARN  AZ-GOV-04    1 assignments, not enforced: Protector47 Azure baseline
FAIL  AZ-IAM-01    4 Owners (max 3): alice@example.com, bob@example.com, carol@example.com, vendor_partner.example#EXT#@example.onmicrosoft.com
FAIL  AZ-IAM-08    ci-deployer (User Access Administrator)
FAIL  AZ-LOG-01    partial-law missing Security, Policy, Alert
FAIL  AZ-NET-01    SSH or RDP open to the internet: nsg-legacy/default-allow-rdp, nsg-legacy/admin-range
FAIL  AZ-DATA-01   anonymous blob access allowed: examplelegacydata
FAIL  AZ-DATA-07   sql-legacy:allow Azure services (AllowAllWindowsAzureIps), sql-legacy:allow all (temp-allow-all)
FAIL  AZ-COMP-04   aks-legacy:local accounts on, aks-legacy:no Azure RBAC
...
PASS 0  FAIL 27  WARN 1  SKIP 0
```

That output is from the bad fixture in [tests/fixtures/](tests/fixtures/). Useful flags:

- `--save snapshot.json` writes everything collected. Keep it as audit evidence.
- `--snapshot snapshot.json` reruns the checks offline against a saved snapshot.
- `--json` prints machine readable results.
- `--max-owners N` changes the Owner limit for AZ-IAM-01.

The exit code is the number of FAIL results, so a scheduled job can alert on non zero. A check reports SKIP when the az call failed (missing permission or provider not registered) and WARN when the answer needs a person, for example a policy assignment still in DoNotEnforce or a SQL server with public access and narrow firewall rules. Tenant level controls (management groups, root scope, Entra logs, access reviews) need the guides and a tenant level reviewer.

## Using the policies

The definitions are starting points. Before assigning:

1. Deploy the definitions and initiative to your intermediate root management group. `bash scripts/deploy-policies.sh --management-group NAME` prints the commands. Add `--apply` to run them.
2. Assign the initiative at the landing zone group with enforcement mode DoNotEnforce, wait for a compliance scan, and fix or exempt what shows up.
3. Switch to Default on nonprod, then prod.

Guide 01 has the rollout notes. Some definitions default to Audit because Deny breaks clients that are not ready (shared key, network defaults, Cosmos DB local auth, AKS local accounts). [templates/policy-exemption-request.md](templates/policy-exemption-request.md) is the form for exceptions.

Azure has built in definitions for many of these settings. Use them where they match. The custom ones here are short enough to read in a review and their rule logic is tested in CI.

## Related Protector47 repos

- [identity-hardening-guide](https://github.com/Protector47/identity-hardening-guide) for the Entra ID tenant: Conditional Access, PIM settings, app consent.
- [aws-account-hardening-guide](https://github.com/Protector47/aws-account-hardening-guide) and [gcp-organization-hardening-guide](https://github.com/Protector47/gcp-organization-hardening-guide) if you run more than one cloud.
- [kubernetes-hardening-guide](https://github.com/Protector47/kubernetes-hardening-guide) for controls inside AKS clusters.
- [cicd-pipeline-hardening-guide](https://github.com/Protector47/cicd-pipeline-hardening-guide) for the pipelines that deploy with federated credentials.

## Contributing

Corrections, settings that have changed, and verify steps that worked in production are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).

---

Maintained by [Protector47](https://github.com/Protector47) | <https://www.protector47.com/>
