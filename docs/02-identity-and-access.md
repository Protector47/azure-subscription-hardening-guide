# 02. Identity and access

Azure RBAC is where most subscription compromises go from one foothold to everything. The usual chain: a user with standing Owner gets phished, or a pipeline secret with Contributor at subscription scope leaks, or a guest vendor account kept its Owner after the project ended.

Tenant controls (Conditional Access, MFA, PIM settings, app consent) are in [identity-hardening-guide](https://github.com/Protector47/identity-hardening-guide). This page covers role assignments on subscriptions and the identities workloads use.

Controls on this page: AZ-IAM-01 to AZ-IAM-10.

## Owners (AZ-IAM-01)

Three or fewer standing Owners per subscription, counting inherited assignments. Typically: the platform owners group (through PIM), one break glass account, and the platform IaC identity.

```bash
az role assignment list --include-inherited --role Owner \
  --scope "/subscriptions/$SUB_ID" \
  --query "[].{who:principalName,type:principalType,scope:scope}" -o table
```

Owner on a resource group is fine for app teams that own that group. The check only counts assignments at subscription scope and above.

## PIM for privileged roles (AZ-IAM-02)

Owner, Contributor, User Access Administrator, and Role Based Access Control Administrator should be eligible through PIM for Groups or PIM for Azure resources, with approval or at least justification and a short activation window.

Eligible assignments do not show in `az role assignment list`. Active ones do. So an active assignment of those roles to a user is either a break glass account or a problem. Pass break glass object ids with `--break-glass` so the check skips them.

Assign roles to groups, not users. It makes access reviews and leaver processing work.

## Guests (AZ-IAM-03)

Guest accounts are B2B users whose credentials and MFA you do not control. Give them Reader or a narrow custom role if they must have access. Never a privileged role.

```bash
az role assignment list --all --include-inherited \
  --query "[?contains(principalName, '#EXT#')].{who:principalName,role:roleDefinitionName,scope:scope}" -o table
```

## Custom roles (AZ-IAM-04)

A custom role with `*` in `actions` is Owner with extra steps. A custom role with `Microsoft.Authorization/roleAssignments/write` lets the holder grant themselves anything. Use `notActions` carefully, it is not a deny. It only subtracts from what the same role grants.

```bash
az role definition list --custom-role-only true --scope "/subscriptions/$SUB_ID" \
  --query "[].{name:roleName,actions:permissions[0].actions}" -o json
```

## Delegated role assignment (AZ-IAM-05)

App teams often need to grant their own managed identities data plane roles. Do not give them User Access Administrator for that. Give Role Based Access Control Administrator with a condition that limits assignable roles, for example only Storage Blob Data Reader and Key Vault Secrets User, and blocks Owner, UAA, and RBAC Administrator.

```bash
az role assignment list --role "Role Based Access Control Administrator" \
  --all --include-inherited --query "[].{who:principalName,condition:condition}" -o table
```

Every row should have a condition.

## Managed identities over secrets (AZ-IAM-06)

A workload running in Azure (App Service, Functions, AKS with workload identity, VMs, Container Apps) should use a managed identity. A service principal with a client secret means a long lived credential in a config file or pipeline variable.

For app registrations that remain:

```bash
az ad app credential list --id "$APP_ID" --query "[].{hint:hint,end:endDateTime}" -o table
```

Prefer certificates over secrets, keep lifetimes short, and set a tenant app management policy to block new secrets where you can.

## CI with federation (AZ-IAM-07)

GitHub Actions, GitLab, and Azure DevOps can all exchange an OIDC token for an Entra token. No secret is stored. The subject claim is the trust boundary, so pin it:

```bash
az identity federated-credential create \
  --name gh-orders-prod \
  --identity-name id-orders-deploy-prod --resource-group rg-orders-identity \
  --issuer https://token.actions.githubusercontent.com \
  --subject repo:example-org/orders:environment:prod \
  --audiences api://AzureADTokenExchange
```

Use `environment:` subjects with GitHub environment protection rules for prod. A `ref:refs/heads/main` subject lets anyone who can push to main deploy. One identity per repo and environment. The `federated-credential-written` alert catches new trust relationships. Pipeline side controls are in [cicd-pipeline-hardening-guide](https://github.com/Protector47/cicd-pipeline-hardening-guide).

## Privileged service principals (AZ-IAM-08)

A service principal with Owner or User Access Administrator at subscription scope can grant itself or anyone else any role, and no MFA protects it. Allow it for the platform IaC identity only. Give deployment identities Contributor at the resource group they deploy, or a custom role.

Pass the approved object ids with `--allow-sp`.

## Orphaned assignments (AZ-IAM-09)

When a user, group, or service principal is deleted, its role assignments stay and show `principalType` Unknown. They are harmless until the object id is restored from the recycle bin, and they make reviews noisy.

```bash
az role assignment list --all --include-inherited --query "[?principalType=='Unknown'].id" -o tsv
```

Delete them after checking they are not a soft deleted object you plan to restore.

## Access reviews (AZ-IAM-10)

Set an Entra access review on the PIM eligible groups and on Azure resource roles at the landing zone management group. Quarterly, reviewers are the group owners, and "if reviewers do not respond" is set to remove access. A review nobody acts on is the same as no review.
