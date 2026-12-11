# Control index

Generated from [controls/controls.yaml](../controls/controls.yaml) by `scripts/build_index.py`. Do not edit by hand.

58 controls: 6 critical, 29 high, 23 medium. 28 have an automated check in `scripts/azure_readonly_check.py`.

Scope `Tenant` means it is set once at the tenant root or a management group. `Every subscription` means each subscription must pass on its own, even when a policy is inherited.

## Management groups, subscriptions, and Azure Policy

| ID | Control | Severity | Scope | Auto | Verify |
| --- | --- | --- | --- | --- | --- |
| [AZ-GOV-01](01-governance-and-policy.md) | Place every subscription under a landing zone management group (platform, prod, nonprod, sandbox, decommissioned), never directly under the tenant root group | high | Tenant | manual | `az account management-group show --name TENANT_ID --expand --recurse` shows no subscription as a direct child of the tenant root group. |
| [AZ-GOV-02](01-governance-and-policy.md) | Keep role assignments at the root scope and the tenant root group limited to break glass and the platform IaC identity, and alert on elevate access | critical | Tenant | manual | `az role assignment list --scope / --include-inherited` and the same call with `--scope /providers/Microsoft.Management/managementGroups/TENANT_ID` list only the approved principals. |
| [AZ-GOV-03](01-governance-and-policy.md) | Set a default management group for new subscriptions and require authorization to create management groups | medium | Tenant | manual | `az account management-group hierarchy-settings list --name TENANT_ID` shows `defaultManagementGroup` set to the sandbox or quarantine group and `requireAuthorizationForGroupCreation` true. |
| [AZ-GOV-04](01-governance-and-policy.md) | Assign the baseline policy initiative at the landing zone management group so every subscription inherits it in Default enforcement mode | high | Every subscription | `policy_assignments` | `az policy assignment list --disable-scope-strict-match` on the subscription shows the baseline assignment with `enforcementMode` Default. |
| [AZ-GOV-05](01-governance-and-policy.md) | Restrict resource locations with an allowed locations policy, with a separate list for global services | medium | Tenant | manual | The allowed locations assignment is listed at the landing zone group and `az policy state summarize` shows no noncompliant resources for it. |
| [AZ-GOV-06](01-governance-and-policy.md) | Require owner and data classification tags on resource groups | medium | Tenant | manual | `az group list --query "[?tags.owner==null]"` returns nothing in each subscription. |
| [AZ-GOV-07](01-governance-and-policy.md) | Put CanNotDelete locks on the log workspace, production Key Vaults, the hub network, and backup vaults | medium | Every subscription | manual | `az lock list` shows a CanNotDelete lock on each listed resource or its resource group. |
| [AZ-GOV-08](01-governance-and-policy.md) | Make every policy exemption time bound with an expiry date and a ticket reference | medium | Every subscription | `policy_exemption_expiry` | `az policy exemption list --disable-scope-strict-match --query "[?expiresOn==null]"` returns nothing. |

## Identity and access

| ID | Control | Severity | Scope | Auto | Verify |
| --- | --- | --- | --- | --- | --- |
| [AZ-IAM-01](02-identity-and-access.md) | Keep standing Owner assignments on a subscription to three or fewer principals | critical | Every subscription | `owner_count` | `az role assignment list --include-inherited --role Owner --scope /subscriptions/SUB_ID` returns three or fewer entries. |
| [AZ-IAM-02](02-identity-and-access.md) | Grant Owner, Contributor, User Access Administrator, and Role Based Access Control Administrator to users only through PIM eligible assignments to groups | high | Every subscription | `privileged_direct_users` | Active assignments of those roles with `principalType` User are absent from `az role assignment list --all --include-inherited`. PIM shows the eligible group assignments. |
| [AZ-IAM-03](02-identity-and-access.md) | Give no privileged Azure role to guest accounts | high | Every subscription | `guest_privileged` | No assignment of Owner, Contributor, User Access Administrator, or Role Based Access Control Administrator has a principal name containing `#EXT#`. |
| [AZ-IAM-04](02-identity-and-access.md) | Keep custom roles free of wildcard actions and Microsoft.Authorization write actions | high | Every subscription | `custom_role_wildcards` | `az role definition list --custom-role-only true --scope /subscriptions/SUB_ID` shows no `*` or `Microsoft.Authorization/*` in `actions`. |
| [AZ-IAM-05](02-identity-and-access.md) | Delegate role assignment to app teams with Role Based Access Control Administrator plus a condition that limits which roles they can assign | medium | Every subscription | manual | Every delegated Role Based Access Control Administrator assignment has a non empty `condition` in `az role assignment list --role "Role Based Access Control Administrator"`. |
| [AZ-IAM-06](02-identity-and-access.md) | Run workloads with managed identities, not service principals holding client secrets | high | Tenant | manual | For each workload app registration, `az ad app credential list --id APP_ID` returns no passwords. Workloads in Azure use a system or user assigned identity. |
| [AZ-IAM-07](02-identity-and-access.md) | Use workload identity federation for CI with the subject pinned to one repository and environment | high | Every subscription | manual | `az identity federated-credential list --identity-name NAME -g RG` shows subjects like `repo:org/app:environment:prod`, never a bare repository or branch wildcard. |
| [AZ-IAM-08](02-identity-and-access.md) | Give no service principal or managed identity Owner or User Access Administrator at subscription scope, except the approved platform IaC identity | high | Every subscription | `sp_privileged` | `az role assignment list --include-inherited --scope /subscriptions/SUB_ID` shows service principals with those roles only for the approved object ids. |
| [AZ-IAM-09](02-identity-and-access.md) | Remove role assignments whose principal no longer exists | medium | Every subscription | `orphaned_assignments` | `az role assignment list --all --include-inherited` has no entries with `principalType` Unknown. |
| [AZ-IAM-10](02-identity-and-access.md) | Review privileged Azure resource roles quarterly with an access review and remove what is not reconfirmed | medium | Tenant | manual | The access review for Azure resource roles shows a completed instance in the last 90 days with decisions applied. |

## Logging

| ID | Control | Severity | Scope | Auto | Verify |
| --- | --- | --- | --- | --- | --- |
| [AZ-LOG-01](03-logging.md) | Export the subscription Activity Log, all categories, to the central Log Analytics workspace | critical | Every subscription | `activity_log_export` | `az monitor diagnostic-settings subscription list` shows a setting with a `workspaceId` and Administrative, Security, Policy, and Alert enabled. |
| [AZ-LOG-02](03-logging.md) | Keep security logs for at least 365 days, interactive or archive, in a workspace in the platform logging subscription | high | Tenant | manual | `az monitor log-analytics workspace table show` for AzureActivity and SigninLogs shows `totalRetentionInDays` of 365 or more. |
| [AZ-LOG-03](03-logging.md) | Archive a copy of security logs to storage with a locked time based retention policy | medium | Tenant | manual | `az storage container immutability-policy show` on the archive container shows state Locked and the agreed retention days. |
| [AZ-LOG-04](03-logging.md) | Deploy resource diagnostic settings for Key Vault, Storage, SQL, AKS, Azure Firewall, and WAF through policy | high | Every subscription | manual | `az policy state list --filter "complianceState eq 'NonCompliant'"` has no results for the diagnostic settings assignments. |
| [AZ-LOG-05](03-logging.md) | Send Microsoft Entra sign in and audit logs to the same central workspace | high | Tenant | manual | `az monitor diagnostic-settings list --resource /providers/microsoft.aadiam` (or the Entra admin center diagnostic settings page) shows the workspace with SignInLogs and AuditLogs enabled. |
| [AZ-LOG-06](03-logging.md) | Enable virtual network flow logs on production VNets | medium | Every subscription | manual | `az network watcher flow-log list --location REGION` shows an enabled flow log targeting each production VNet. |
| [AZ-LOG-07](03-logging.md) | Limit who can delete or change log settings and workspaces to the platform team and the IaC identity | medium | Tenant | manual | `az role assignment list --scope WORKSPACE_ID --include-inherited` shows write roles only for the platform group and IaC identity. |

## Network

| ID | Control | Severity | Scope | Auto | Verify |
| --- | --- | --- | --- | --- | --- |
| [AZ-NET-01](04-network.md) | Allow no inbound SSH or RDP from the internet in any network security group | critical | Every subscription | `nsg_admin_ports` | `az network nsg list` shows no Allow Inbound rule with source `*`, `Internet`, or `0.0.0.0/0` covering port 22 or 3389. |
| [AZ-NET-02](04-network.md) | Attach no public IP to VM network interfaces, and use Bastion or just in time access for admin sessions | high | Every subscription | `nic_public_ip` | `az network nic list --query "[].ipConfigurations[].publicIPAddress.id"` returns only approved appliances. |
| [AZ-NET-03](04-network.md) | Centralize private DNS zones for private endpoints in the hub and link them through policy | medium | Tenant | manual | `az network private-dns zone list` in spoke subscriptions returns no privatelink zones. The hub subscription holds them all. |
| [AZ-NET-04](04-network.md) | Route spoke egress through Azure Firewall or an inspected NVA with a 0.0.0.0/0 user defined route | high | Every subscription | manual | `az network route-table list` shows a 0.0.0.0/0 route to the firewall private IP on every workload subnet route table. |
| [AZ-NET-05](04-network.md) | Associate a network security group with every subnet that supports one | medium | Every subscription | `subnet_nsg` | `az network vnet list` shows `networkSecurityGroup` on every subnet except GatewaySubnet, AzureFirewallSubnet, AzureFirewallManagementSubnet, RouteServerSubnet, and AzureBastionSubnet. |
| [AZ-NET-06](04-network.md) | Put internet facing web apps behind Application Gateway WAF or Front Door WAF in Prevention mode | high | Every subscription | manual | `az network application-gateway waf-policy list --query "[].policySettings.mode"` and the Front Door WAF policies show Prevention. |
| [AZ-NET-07](04-network.md) | Enable DDoS Network Protection on VNets that host public endpoints you need to keep up | medium | Every subscription | manual | `az network vnet list --query "[].{n:name,ddos:enableDdosProtection}"` shows true on the listed VNets. |
| [AZ-NET-08](04-network.md) | Restrict App Service and Function App inbound with access restrictions or private endpoints, including the scm site | medium | Every subscription | manual | `az webapp config access-restriction show -g RG -n APP` shows a default Deny action for both the main and scm site, or public network access is Disabled. |

## Data protection

| ID | Control | Severity | Scope | Auto | Verify |
| --- | --- | --- | --- | --- | --- |
| [AZ-DATA-01](05-data-protection.md) | Disallow anonymous blob access on every storage account | critical | Every subscription | `storage_public_blob` | `az storage account list` shows `allowBlobPublicAccess` false on every account. |
| [AZ-DATA-02](05-data-protection.md) | Require HTTPS and TLS 1.2 or later on every storage account | high | Every subscription | `storage_tls` | Every storage account shows `enableHttpsTrafficOnly` true and `minimumTlsVersion` TLS1_2 or TLS1_3. |
| [AZ-DATA-03](05-data-protection.md) | Disable shared key authorization on storage accounts where clients can use Entra ID | high | Every subscription | `storage_shared_key` | `az storage account list --query "[].{n:name,sk:allowSharedKeyAccess}"` shows false, except accounts on the documented exception list. |
| [AZ-DATA-04](05-data-protection.md) | Set storage network default action to Deny or disable public network access on production accounts | high | Every subscription | `storage_network` | Each production account shows `networkRuleSet.defaultAction` Deny or `publicNetworkAccess` Disabled. |
| [AZ-DATA-05](05-data-protection.md) | Use the RBAC permission model and purge protection on every Key Vault | high | Every subscription | `kv_rbac_purge` | `az keyvault show -n VAULT` shows `enableRbacAuthorization` true and `enablePurgeProtection` true. |
| [AZ-DATA-06](05-data-protection.md) | Disable public network access on Key Vaults or set the firewall default action to Deny | medium | Every subscription | `kv_network` | `az keyvault show -n VAULT` shows `publicNetworkAccess` Disabled or `networkAcls.defaultAction` Deny. |
| [AZ-DATA-07](05-data-protection.md) | Disable public network access on Azure SQL servers and remove allow all and allow Azure services firewall rules | critical | Every subscription | `sql_network` | `az sql server list` shows `publicNetworkAccess` Disabled, or `az sql server firewall-rule list` has no 0.0.0.0 to 255.255.255.255 or 0.0.0.0 to 0.0.0.0 rule. |
| [AZ-DATA-08](05-data-protection.md) | Set minimum TLS 1.2 on Azure SQL servers and turn on Microsoft Entra only authentication | high | Every subscription | `sql_tls_entra` | `az sql server list` shows `minimalTlsVersion` 1.2 or later and `administrators.azureAdOnlyAuthentication` true. |
| [AZ-DATA-09](05-data-protection.md) | Disable key based (local) authentication on Cosmos DB accounts and use Entra ID data plane RBAC | high | Every subscription | `cosmos_local_auth` | `az cosmosdb list --query "[].{n:name,local:disableLocalAuth}"` shows true. |
| [AZ-DATA-10](05-data-protection.md) | Protect production backups with soft delete, immutability, and a Resource Guard owned by a separate team | medium | Every subscription | manual | `az backup vault show` shows soft delete enabled and immutability Locked. The vault has a Resource Guard mapping in another subscription. |
| [AZ-DATA-11](05-data-protection.md) | Use customer managed keys where data classification requires it, held in a separate vault with purge protection | medium | Every subscription | manual | `az storage account show --query encryption.keySource` returns Microsoft.Keyvault for the in scope accounts, and the key vault has purge protection. |

## Compute, AKS, and App Service

| ID | Control | Severity | Scope | Auto | Verify |
| --- | --- | --- | --- | --- | --- |
| [AZ-COMP-01](06-compute-aks-appservice.md) | Build new VMs with Trusted Launch, Secure Boot, and vTPM enabled | medium | Every subscription | `vm_trusted_launch` | `az vm list --query "[].securityProfile.securityType"` shows TrustedLaunch or ConfidentialVM for every VM built after the cutover. |
| [AZ-COMP-02](06-compute-aks-appservice.md) | Sign in to VMs with Microsoft Entra ID through Bastion, with no shared local admin password | high | Every subscription | manual | `az vm extension list` shows AADLoginForWindows or AADSSHLoginForLinux, and the local admin password is unique per VM and stored in Key Vault. |
| [AZ-COMP-03](06-compute-aks-appservice.md) | Assess and patch VMs on a schedule with Azure Update Manager | medium | Every subscription | manual | Azure Resource Graph query on patchassessmentresources shows every VM assessed in the last 7 days and no critical updates older than the SLA. |
| [AZ-COMP-04](06-compute-aks-appservice.md) | Disable local accounts on AKS and use Microsoft Entra ID with Azure RBAC for Kubernetes authorization | high | Every subscription | `aks_local_accounts` | `az aks show -g RG -n CLUSTER` shows `disableLocalAccounts` true and `aadProfile.enableAzureRbac` true. |
| [AZ-COMP-05](06-compute-aks-appservice.md) | Expose the AKS API server only privately or to authorized IP ranges | high | Every subscription | `aks_api_exposure` | `az aks show` shows `apiServerAccessProfile.enablePrivateCluster` true or a non empty `authorizedIpRanges`. |
| [AZ-COMP-06](06-compute-aks-appservice.md) | Use AKS workload identity for pods and keep public IPs off node pools | high | Every subscription | manual | `az aks show` shows `securityProfile.workloadIdentity.enabled` true and every agent pool has `enableNodePublicIp` false. |
| [AZ-COMP-07](06-compute-aks-appservice.md) | Disable the admin user on container registries and pull with managed identities | high | Every subscription | `acr_admin_user` | `az acr list --query "[].{n:name,admin:adminUserEnabled}"` shows false. |
| [AZ-COMP-08](06-compute-aks-appservice.md) | Set App Service and Function Apps to HTTPS only, minimum TLS 1.2, and FTP disabled | high | Every subscription | `webapp_https` | `az webapp list` shows `httpsOnly` true. `az webapp config show` shows `minTlsVersion` 1.2 or later and `ftpsState` Disabled. |

## Detection and response

| ID | Control | Severity | Scope | Auto | Verify |
| --- | --- | --- | --- | --- | --- |
| [AZ-DET-01](07-detection-and-response.md) | Enable Defender for Cloud plans for servers, storage, Key Vault, Resource Manager, SQL, and containers on production subscriptions | high | Every subscription | `defender_plans` | `az security pricing list` shows pricingTier Standard for VirtualMachines, StorageAccounts, KeyVaults, Arm, SqlServers, and Containers. |
| [AZ-DET-02](07-detection-and-response.md) | Set a Defender for Cloud security contact that reaches the on call team for high severity alerts | medium | Every subscription | `security_contact` | `az security contact list` shows a shared mailbox and alert notifications on. |
| [AZ-DET-03](07-detection-and-response.md) | Deploy the Activity Log alert queries in examples/alerts as scheduled query rules routed to on call | high | Tenant | manual | `az monitor scheduled-query list` in the platform subscription shows one enabled rule per file in examples/alerts with an action group attached. |
| [AZ-DET-04](07-detection-and-response.md) | Continuously export Defender alerts and recommendations to the central workspace | medium | Every subscription | manual | `az security automation list` shows an automation exporting Alerts and Assessments to the workspace. |
| [AZ-DET-05](07-detection-and-response.md) | Keep a tested runbook for leaked storage keys, SAS tokens, and service principal secrets | high | Tenant | manual | templates/leaked-credential-runbook.md is filled in for your environment and was exercised in the last 12 months. |
| [AZ-DET-06](07-detection-and-response.md) | Run the read only check per subscription each quarter and keep the snapshot as evidence | medium | Every subscription | manual | A dated snapshot and result file from `scripts/azure_readonly_check.py --save` exists for every subscription for the last quarter. |
