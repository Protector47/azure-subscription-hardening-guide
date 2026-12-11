# Leaked credential runbook

For a storage account key, SAS token, service principal secret or certificate, or suspected misuse of a federated credential. Fill in the blanks for your environment before you need it.

| Field | Value |
| --- | --- |
| On call contact | |
| Platform owner with Owner through PIM | |
| Central workspace | |
| Incident channel | |

## 1. Scope (first 15 minutes)

- What leaked, where it was seen (repo, paste site, ticket, laptop), and since when.
- Which resource or app it belongs to:

```bash
az storage account list --query "[?name=='ACCOUNT'].{rg:resourceGroup,sub:id}" -o table
az ad sp show --id APP_ID --query "{name:displayName,objectId:id}"
```

- What it can reach. For a service principal, list role assignments:

```bash
az role assignment list --assignee APP_ID --all --include-inherited -o table
```

## 2. Contain

### Storage account key or SAS

1. Move apps that use keys to the key that did not leak, or better, to Entra ID.
2. Rotate the leaked key: `az storage account keys renew -n ACCOUNT -g RG --key primary`
3. Rotate the other key once apps have moved. SAS tokens signed with either key stay valid until that key is rotated.
4. For user delegation SAS, revoke delegation keys: `az storage account revoke-delegation-keys -n ACCOUNT -g RG`
5. If clients can use Entra ID, disable shared key now (AZ-DATA-03).

### Service principal secret or certificate

1. Remove the credential: `az ad app credential delete --id APP_ID --key-id KEY_ID`
2. Tokens already issued stay valid until expiry. To stop access now, disable sign in: `az ad sp update --id APP_ID --set accountEnabled=false`
3. Add a new credential only after you know how the old one leaked.

### Federated credential misuse

1. Delete the federated credential: `az identity federated-credential delete --name NAME --identity-name IDENTITY -g RG`
2. Check the subject was pinned (AZ-IAM-07). A broad subject means any branch or fork matching it could have used it.

## 3. Investigate

What the credential did. Storage key use shows in StorageBlobLogs with `AuthenticationType` Key or SAS. Service principal use shows in AADServicePrincipalSignInLogs and AzureActivity.

```kusto
AzureActivity
| where TimeGenerated > ago(30d)
| where Caller == "APP_ID_OR_OBJECT_ID"
| summarize count() by OperationNameValue, CallerIpAddress, bin(TimeGenerated, 1d)
```

```kusto
StorageBlobLogs
| where TimeGenerated > ago(30d)
| where AccountName == "ACCOUNT" and AuthenticationType in ("AccountKey", "SAS")
| summarize count() by CallerIpAddress, OperationName, bin(TimeGenerated, 1h)
```

## 4. Close

- [ ] Credential revoked and replaced
- [ ] Source of the leak fixed (secret scanning, pipeline change, laptop wiped)
- [ ] Access logs reviewed for the exposure window
- [ ] Data owners told if data was read
- [ ] Control gaps filed as tickets
