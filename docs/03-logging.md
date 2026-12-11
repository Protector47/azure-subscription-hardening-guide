# 03. Logging

When something goes wrong in Azure, the first question is "who changed what, from where". The Activity Log answers it, but only for 90 days and only in the portal unless you export it. Most investigations I have seen stall because the export was never set up or was turned off a month earlier.

Controls on this page: AZ-LOG-01 to AZ-LOG-07.

## Activity Log export (AZ-LOG-01)

One subscription diagnostic setting, sending every category to the central workspace:

```bash
az monitor diagnostic-settings subscription create \
  --name to-central-law \
  --location westeurope \
  --workspace "/subscriptions/$PLATFORM_SUB/resourceGroups/rg-logging/providers/Microsoft.OperationalInsights/workspaces/law-security" \
  --logs '[{"category":"Administrative","enabled":true},{"category":"Security","enabled":true},
           {"category":"ServiceHealth","enabled":true},{"category":"Alert","enabled":true},
           {"category":"Recommendation","enabled":true},{"category":"Policy","enabled":true},
           {"category":"Autoscale","enabled":true},{"category":"ResourceHealth","enabled":true}]'
```

At scale, assign the built in "Configure Azure Activity logs to stream to specified Log Analytics workspace" policy at the intermediate root with a managed identity, so new subscriptions get it without a ticket. The check requires a workspace target with Administrative, Security, Policy, and Alert enabled.

## Retention (AZ-LOG-02)

Keep security tables for at least a year. Log Analytics retention is set per table now. Interactive retention for the period you query often (90 days is common) and total retention, which includes the low cost long term tier, for the rest.

```bash
az monitor log-analytics workspace table update \
  --resource-group rg-logging --workspace-name law-security \
  --name AzureActivity --retention-time 90 --total-retention-time 730
az monitor log-analytics workspace table show \
  --resource-group rg-logging --workspace-name law-security --name AzureActivity \
  --query "{interactive:retentionInDays,total:totalRetentionInDays}"
```

Do the same for SigninLogs, AuditLogs, AzureDiagnostics, and the Defender tables you use.

## Immutable archive (AZ-LOG-03)

A workspace admin can still purge data. For logs you may need in court or for a regulator, also export to a storage account container with a locked time based retention policy. Locked means nobody, including you, can shorten it or delete the blobs until it expires. Test with an unlocked policy first.

```bash
az storage container immutability-policy create \
  --account-name examplelogarchive --container-name activity \
  --period 730
az storage container immutability-policy show \
  --account-name examplelogarchive --container-name activity
```

Put the archive account in the platform management subscription with its own CanNotDelete lock (AZ-GOV-07).

## Resource logs (AZ-LOG-04)

The Activity Log shows control plane writes. It does not show who read a secret, downloaded a blob, or ran a query. For that you need resource diagnostic settings:

| Resource | Categories worth having |
| --- | --- |
| Key Vault | AuditEvent |
| Storage (blob, file, queue, table) | StorageRead, StorageWrite, StorageDelete |
| Azure SQL | SQLSecurityAuditEvents (with server auditing on) |
| AKS | kube-audit-admin, guard |
| Azure Firewall | Resource specific tables (AZFWNetworkRule, AZFWApplicationRule, AZFWDnsQuery) |
| Application Gateway and Front Door WAF | Firewall log |

Use the built in "Enable logging by category group" deployIfNotExists policies so new resources get settings automatically. Storage read logs are high volume. Start with prod accounts that hold sensitive data.

## Entra ID logs (AZ-LOG-05)

Most Azure incidents start with an identity. Send SignInLogs, NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs, ManagedIdentitySignInLogs, and AuditLogs to the same workspace, so you can join a suspicious sign in to what that identity did in AzureActivity. The `elevate-access-used` alert depends on AuditLogs being there.

## Flow logs (AZ-LOG-06)

NSG flow logs can no longer be created for new deployments and are being retired. Use virtual network flow logs, which cover the whole VNet including traffic that never touches an NSG.

```bash
az network watcher flow-log create \
  --location westeurope --name fl-vnet-orders-prod \
  --vnet vnet-orders-prod --resource-group rg-orders-network \
  --storage-account examplenetlogs \
  --workspace law-security --traffic-analytics true --interval 10
az network watcher flow-log list --location westeurope -o table
```

## Who can touch logs (AZ-LOG-07)

Anyone with Contributor on the workspace can change retention, delete tables, or remove the diagnostic setting. Keep write access to the platform management subscription to the platform group (through PIM) and the IaC identity. App teams read their own data with resource context access (`Use resource or workspace permissions` access control mode), not with workspace wide Reader.

```bash
az role assignment list --include-inherited -o table \
  --scope "/subscriptions/$PLATFORM_SUB/resourceGroups/rg-logging/providers/Microsoft.OperationalInsights/workspaces/law-security"
```

The `diagnostic-setting-removed` alert catches the most common way logs go quiet.
