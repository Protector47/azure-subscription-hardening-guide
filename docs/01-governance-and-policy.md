# 01. Management groups, subscriptions, and Azure Policy

The management group tree decides which policies and role assignments a subscription inherits. Get it right once and every new subscription starts hardened. Get it wrong and every subscription is a one off.

Controls on this page: AZ-GOV-01 to AZ-GOV-08.

## Hierarchy (AZ-GOV-01)

A layout that holds up in most organizations:

```text
Tenant Root Group
└── example (intermediate root, all assignments start here)
    ├── platform
    │   ├── identity
    │   ├── management      (Log Analytics, automation)
    │   └── connectivity    (hub VNets, firewall, DNS)
    ├── landingzones
    │   ├── prod
    │   └── nonprod
    ├── sandbox
    └── decommissioned
```

Rules:

- Nothing is assigned at Tenant Root Group except what Microsoft requires. Use the intermediate root (`example` above) so you can move or test the whole tree.
- Policy and RBAC differences belong at management group level, not per subscription. If prod and nonprod need different rules, they sit under different groups.
- `decommissioned` carries a deny all policy. Moving a subscription there is the first step of deletion, not the last.

```bash
az account management-group show --name "$TENANT_ID" --expand --recurse \
  --query "children[?type=='/subscriptions'].displayName"
```

That should return an empty list.

## Root scope access (AZ-GOV-02)

Two places give tenant wide control:

1. **Root scope `/`.** A Global Administrator can toggle "Access management for Azure resources" in Entra ID and get User Access Administrator at `/`. That is elevate access. It is the break glass path, and it is how an attacker who has a Global Admin session gets into every subscription.
2. **Tenant Root Group and the intermediate root.** Owner or User Access Administrator here inherits to every subscription.

```bash
az role assignment list --scope / --include-inherited -o table
az role assignment list --include-inherited -o table \
  --scope "/providers/Microsoft.Management/managementGroups/$TENANT_ID"
```

Both lists should hold only the break glass accounts (and only during an exercise for `/`) and the platform IaC identity. Remove any leftover elevate access assignment right after use:

```bash
az role assignment delete --assignee USER_OBJECT_ID --role "User Access Administrator" --scope /
```

The `elevate-access-used` alert in [examples/alerts/](../examples/alerts/) pages on every use.

## Hierarchy settings (AZ-GOV-03)

By default a new subscription lands under Tenant Root Group and any user can create management groups. Change both:

```bash
az account management-group hierarchy-settings create \
  --name "$TENANT_ID" \
  --default-management-group "/providers/Microsoft.Management/managementGroups/sandbox" \
  --require-authorization-for-group-creation true
```

Pick `sandbox` or a dedicated quarantine group with strict policy, so a subscription created outside the vending process is restricted until someone moves it.

## Baseline initiative (AZ-GOV-04)

[policies/definitions/](../policies/definitions/) holds 16 custom definitions and [policies/initiative/](../policies/initiative/) groups them into one initiative. Deploy the definitions to the intermediate root, then assign the initiative at `landingzones`:

```bash
bash scripts/deploy-policies.sh --management-group example            # prints the commands
bash scripts/deploy-policies.sh --management-group example --apply    # runs them

az policy assignment create \
  --name p47-baseline \
  --display-name "Protector47 Azure baseline" \
  --scope /providers/Microsoft.Management/managementGroups/landingzones \
  --policy-set-definition /providers/Microsoft.Management/managementGroups/example/providers/Microsoft.Authorization/policySetDefinitions/protector47-azure-baseline \
  --enforcement-mode DoNotEnforce \
  --params '{"listOfAllowedLocations": {"value": ["uaenorth", "westeurope"]}}'
```

Rollout that has worked without outages:

1. Assign with `--enforcement-mode DoNotEnforce`. Deny effects only report. Wait for a compliance scan (`az policy state trigger-scan`).
2. Review `az policy state summarize --policy-assignment p47-baseline`. Fix or exempt what is noncompliant.
3. Switch to `Default` on nonprod. Watch for failed deployments in pipelines for a week.
4. Switch prod to `Default`.

Some definitions default to Audit on purpose (shared key, network defaults, Cosmos local auth, AKS local accounts). Flipping those to Deny breaks clients that have not moved to Entra ID yet. Move them to Deny per subscription when the inventory is clean.

The read only check reports FAIL when no assignment applies and WARN when one is still in DoNotEnforce.

Azure also ships built in definitions for most of these settings. Use built ins where they exist and match. The custom versions here are short, readable, and tested in CI, which helps when you need to explain a deny to an app team.

## Locations (AZ-GOV-05)

`allowed-locations` denies resources outside the list and skips `global`. Keep the list short. Data residency is the usual driver. Some services deploy to a fixed region (for example certain monitoring components), so check denies in DoNotEnforce mode first.

Resource groups have a location too. Add a second assignment of the same definition with mode All if you also want to restrict where resource group metadata lives.

## Tags (AZ-GOV-06)

`require-rg-tags` denies resource groups without `owner` and `dataClassification`. Tags on the resource group are enough for incident routing. Do not require tags on every resource. Plenty of resource types and tools handle tags badly, and the deny noise teaches people to ignore policy.

```bash
az group list --query "[?tags.owner==null].name" -o tsv
```

## Locks (AZ-GOV-07)

CanNotDelete locks on the things that are expensive to lose:

- The central Log Analytics workspace and the log archive storage account
- Key Vaults holding production keys and certificates
- The hub VNet, firewall, and private DNS zones
- Recovery Services and Backup vaults

```bash
az lock create --name do-not-delete --lock-type CanNotDelete \
  --resource-group rg-logging --resource-name law-security \
  --resource-type Microsoft.OperationalInsights/workspaces
az lock list -o table
```

Avoid ReadOnly locks unless you have tested them. A ReadOnly lock on a storage account blocks key listing, and on some resources it blocks operations that look like reads.

## Exemptions (AZ-GOV-08)

Every exemption needs an expiry and a ticket. Use [templates/policy-exemption-request.md](../templates/policy-exemption-request.md).

```bash
az policy exemption create \
  --name legacy-tls-chg1234 \
  --policy-assignment /providers/Microsoft.Management/managementGroups/landingzones/providers/Microsoft.Authorization/policyAssignments/p47-baseline \
  --policy-definition-reference-ids storage-https-tls12 \
  --exemption-category Waiver \
  --expires-on 2027-03-31T00:00:00Z \
  --description "CHG1234 legacy client, migration planned" \
  --scope /subscriptions/SUB_ID/resourceGroups/rg-legacy
```

Scope exemptions to the resource group or resource, never the whole subscription. The `policy-assignment-removed` alert also fires on exemption writes.
