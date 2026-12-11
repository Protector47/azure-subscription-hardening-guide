# 05. Data protection

Storage accounts, Key Vaults, SQL, and Cosmos DB hold the data an attacker wants. In Azure the common failures are anonymous blob access, account keys that work from anywhere, SQL servers with the "allow Azure services" rule, and Key Vaults without purge protection.

Controls on this page: AZ-DATA-01 to AZ-DATA-11.

## Storage

### Anonymous access (AZ-DATA-01)

`allowBlobPublicAccess` false at account level stops any container from being set to public. New accounts default to false. Older accounts often do not.

```bash
az storage account list --query "[].{n:name,public:allowBlobPublicAccess}" -o table
az storage account update -n ACCOUNT -g RG --allow-blob-public-access false
```

If a site really needs public files, serve them through Front Door or a CDN with a private origin. The `storage-public-access-enabled` alert catches the setting being turned back on.

### Transport (AZ-DATA-02)

HTTPS only and TLS 1.2 minimum. Azure Storage is retiring TLS 1.0 and 1.1, so clients on old TLS are already breaking. Find them in storage logs (`TlsVersion` in StorageBlobLogs) before you flip the setting on accounts with legacy clients.

### Shared key (AZ-DATA-03)

Account keys are full admin over the data, never expire, and work from any network the account accepts. SAS tokens signed with them inherit that. Disabling shared key forces Entra ID auth (and user delegation SAS).

```bash
az storage account update -n ACCOUNT -g RG --allow-shared-key-access false
```

Things that still need shared key in some configurations: some older SDKs and tools, certain Azure Files mount paths, and some Azure services that write to your account. Test per account and keep an exception list with owners. The policy defaults to Audit for this reason. The `storage-keys-listed` alert shows who still pulls keys.

### Network (AZ-DATA-04)

Production accounts should have public network access disabled and use private endpoints, or at least default action Deny with specific VNet and IP rules.

```bash
az storage account update -n ACCOUNT -g RG --public-network-access Disabled
az storage account show -n ACCOUNT --query "{pna:publicNetworkAccess,default:networkRuleSet.defaultAction,bypass:networkRuleSet.bypass}"
```

`bypass AzureServices` lets trusted Microsoft services through. Keep it only where a service you use needs it (backup, Defender malware scanning, some log exports).

## Key Vault

### RBAC and purge protection (AZ-DATA-05)

Use the Azure RBAC permission model. Access policies cannot be scoped below the vault, do not show in role assignment reviews, and anyone with Contributor on the vault can edit them and grant themselves secret access.

Purge protection means a deleted vault or secret stays recoverable for the retention period and nobody can purge it early. Without it, an attacker or a bad script can destroy keys that encrypt your data.

```bash
az keyvault update -n VAULT -g RG --enable-rbac-authorization true --enable-purge-protection true
```

Switching an existing vault to RBAC drops access policies. Create matching role assignments first (Key Vault Secrets User, Key Vault Crypto User, and so on) and test.

### Network (AZ-DATA-06)

Same pattern as storage. Private endpoint with public access disabled for production. If you keep the firewall, set default action Deny and allow trusted services only where needed.

```bash
az keyvault show -n VAULT --query "{pna:properties.publicNetworkAccess,default:properties.networkAcls.defaultAction}"
```

## Azure SQL

### Network (AZ-DATA-07)

Two firewall rules cause most of the exposure:

- `0.0.0.0` to `255.255.255.255`: the whole internet.
- `0.0.0.0` to `0.0.0.0`, shown as "Allow Azure services and resources to access this server": any Azure resource in any tenant, which includes an attacker's free trial subscription.

```bash
az sql server list --query "[].{n:name,rg:resourceGroup,pna:publicNetworkAccess}" -o table
az sql server firewall-rule list -g RG -s SERVER -o table
az sql server update -g RG -n SERVER --set publicNetworkAccess=Disabled
```

Use private endpoints. If public access must stay, keep rules to named IPs with a ticket each. The check reports WARN for that case and FAIL for the two rules above. The `sql-firewall-opened` alert catches them being added.

### TLS and Entra only auth (AZ-DATA-08)

```bash
az sql server update -g RG -n SERVER --minimal-tls-version 1.2
az sql server ad-only-auth enable -g RG -n SERVER
```

Entra only auth disables SQL logins, including the server admin login created with the server. That removes the shared password everyone forgets to rotate. Set an Entra group as the server admin first.

## Cosmos DB (AZ-DATA-09)

Cosmos DB keys grant full data access. Disable local auth and use Cosmos DB data plane RBAC with managed identities.

```bash
az cosmosdb update -n ACCOUNT -g RG --disable-local-auth true
```

The Data Explorer in the portal and some SDK versions need extra setup to work with RBAC only. Test in nonprod.

## Backups (AZ-DATA-10)

Ransomware operators in cloud go for backups first. For production Recovery Services and Backup vaults:

- Soft delete on (enhanced soft delete with always on where available)
- Immutability enabled and then locked once you are happy with the retention
- Multi user authorization with a Resource Guard in a separate subscription, owned by a different team, so deleting backups or lowering protection needs a second person

```bash
az backup vault show -g RG -n VAULT --query "properties.securitySettings"
```

Do a restore test each quarter. A backup you have never restored is a guess.

## Customer managed keys (AZ-DATA-11)

Platform managed keys are fine for most data. Use customer managed keys when classification or a regulator requires control over the key lifecycle. Keep CMK keys in a dedicated vault with purge protection, RBAC, and a separate set of admins from the data owners. If the key is lost or disabled, the data is gone too, so the vault needs locks and the deletion alert.

```bash
az storage account show -n ACCOUNT --query "{source:encryption.keySource,vault:encryption.keyVaultProperties.keyVaultUri}"
```
