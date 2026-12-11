# 07. Detection and response

Hardening reduces how often you get hit. This page is about knowing quickly when it happens anyway and having the steps ready.

Controls on this page: AZ-DET-01 to AZ-DET-06.

## Defender for Cloud plans (AZ-DET-01)

Foundational CSPM is free and gives the secure score and recommendations. The workload plans add the threat detection that matters during an incident:

| Plan (pricing name) | What it catches |
| --- | --- |
| Servers (`VirtualMachines`) | EDR through Defender for Endpoint, just in time VM access, vulnerability assessment |
| Storage (`StorageAccounts`) | Unusual access, data exfiltration patterns, malware upload scanning |
| Key Vault (`KeyVaults`) | Unusual secret access, access from suspicious IPs |
| Resource Manager (`Arm`) | Control plane activity from known bad infrastructure, suspicious toolkits |
| Databases (`SqlServers`) | SQL injection patterns, brute force, unusual locations |
| Containers (`Containers`) | Runtime threats in AKS, image vulnerability scanning |

```bash
az security pricing list --query "value[].{plan:name,tier:pricingTier}" -o table
az security pricing create -n Arm --tier Standard
```

Enable them on production subscriptions at minimum. Assign them by policy at the landing zone group so new subscriptions do not start unprotected. Defender CSPM (paid) adds attack path analysis, which helps prioritize the findings from this repo.

## Security contact (AZ-DET-02)

Defender sends high severity alerts by email to the security contact and, optionally, subscription owners. Use a shared mailbox or a distribution list that feeds the on call queue, not a person.

```bash
az security contact list -o json
```

## Alerts (AZ-DET-03)

[examples/alerts/](../examples/alerts/) has 12 KQL queries for events that should not happen without a ticket:

| File | Fires on |
| --- | --- |
| `elevate-access-used.yaml` | A Global Administrator took User Access Administrator at root scope |
| `privileged-role-assigned.yaml` | Owner, Contributor, UAA, or RBAC Administrator assigned outside the IaC identity |
| `policy-assignment-removed.yaml` | Policy assignment deleted or exemption written |
| `diagnostic-setting-removed.yaml` | A diagnostic setting deleted |
| `nsg-rule-internet-admin.yaml` | NSG write that may open SSH or RDP to the internet |
| `storage-keys-listed.yaml` | Storage keys listed by an unexpected caller |
| `storage-public-access-enabled.yaml` | Anonymous blob access turned on |
| `keyvault-deleted-or-purged.yaml` | Key Vault deleted or purge attempted |
| `resource-lock-removed.yaml` | Resource lock deleted |
| `defender-plan-downgraded.yaml` | Defender plan set to Free |
| `federated-credential-written.yaml` | Federated credential added to a managed identity |
| `sql-firewall-opened.yaml` | SQL firewall rule starting at 0.0.0.0 |

Each file has the query, a suggested severity (0 to 4, as Azure Monitor uses), an evaluation frequency, and the control ids it supports. Deploy them as scheduled query rules on the central workspace:

```bash
az monitor scheduled-query create \
  --name p47-diagnostic-setting-removed \
  --resource-group rg-logging \
  --scopes "/subscriptions/$PLATFORM_SUB/resourceGroups/rg-logging/providers/Microsoft.OperationalInsights/workspaces/law-security" \
  --condition "count 'Q1' > 0" \
  --condition-query Q1="$(yq -r .query examples/alerts/diagnostic-setting-removed.yaml)" \
  --evaluation-frequency 5m --window-size 5m \
  --severity 1 \
  --action-groups "/subscriptions/$PLATFORM_SUB/resourceGroups/rg-logging/providers/microsoft.insights/actionGroups/ag-secops-oncall"
```

If you run Microsoft Sentinel, load them as analytics rules instead. Replace the placeholder object ids in `privileged-role-assigned` and `storage-keys-listed` with your own before enabling, and run each query over the last 14 days to see the baseline volume.

## Continuous export (AZ-DET-04)

Defender alerts and recommendations live in Defender for Cloud unless you export them. Set continuous export to the central workspace so they sit next to AzureActivity and sign in logs.

```bash
az security automation list -o table
```

Configure it per subscription with the built in "Deploy export to Log Analytics workspace for Microsoft Defender for Cloud data" policy.

## Leaked credential runbook (AZ-DET-05)

[templates/leaked-credential-runbook.md](../templates/leaked-credential-runbook.md) covers storage account keys, SAS tokens, service principal secrets, and federated credential misuse. Two things people get wrong under pressure:

- Rotating one storage key does not revoke SAS tokens signed with the other. Rotate both, in order, after moving apps to the new key.
- Deleting a service principal secret does not end access tokens already issued. They stay valid until expiry (typically about an hour). Disable the service principal if you need it stopped now.

Fill it in for your environment and run it as a tabletop once a year.

## Quarterly verification (AZ-DET-06)

Run the check against each subscription and keep the output:

```bash
python scripts/azure_readonly_check.py --subscription "$SUB_ID" \
  --break-glass "$BREAK_GLASS_OBJECT_ID" --allow-sp "$IAC_OBJECT_ID" \
  --save "evidence/$(date +%Y-%m)-$SUB_ID.json" > "evidence/$(date +%Y-%m)-$SUB_ID.txt"
```

[templates/quarterly-verification.md](../templates/quarterly-verification.md) lists the manual controls to walk through with the snapshot. The snapshot contains resource names and principal names, so store it with the same access as your audit evidence.
