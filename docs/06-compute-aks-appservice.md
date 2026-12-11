# 06. Compute, AKS, and App Service

Controls on this page: AZ-COMP-01 to AZ-COMP-08. Kubernetes controls inside the cluster (admission policy, NetworkPolicy, pod security) are in [kubernetes-hardening-guide](https://github.com/Protector47/kubernetes-hardening-guide). This page covers the Azure side.

## Virtual machines

### Trusted Launch (AZ-COMP-01)

Trusted Launch adds Secure Boot, vTPM, and boot integrity monitoring. It is the default for new Gen2 VMs in most regions, but images, templates, and older modules still create standard VMs.

```bash
az vm list --query "[].{n:name,type:securityProfile.securityType,sb:securityProfile.uefiSettings.secureBootEnabled,vtpm:securityProfile.uefiSettings.vTpmEnabled}" -o table
```

Existing Gen2 VMs can be upgraded in place after a deallocate. Gen1 VMs need a rebuild or a Gen1 to Trusted Launch upgrade, which needs testing.

### Sign in (AZ-COMP-02)

Use the AADSSHLoginForLinux or AADLoginForWindows extension and the Virtual Machine Administrator Login or User Login roles. Sign in through Bastion. That gives you Conditional Access and MFA on VM sign in and removes shared keys and passwords.

Keep a local admin for recovery only, unique per VM, stored in Key Vault, and rotated. Windows LAPS supports Entra ID joined VMs.

```bash
az vm extension list -g RG --vm-name VM --query "[].name" -o tsv
```

### Patching (AZ-COMP-03)

Azure Update Manager with periodic assessment on every VM, and maintenance configurations per environment. Query the results in Resource Graph:

```bash
az graph query -q "patchassessmentresources
  | where type =~ 'microsoft.compute/virtualmachines/patchassessmentresults'
  | project vm=id, lastAssessed=properties.lastModifiedDateTime, critical=properties.availablePatchCountByClassification.critical"
```

## AKS

### Local accounts and Azure RBAC (AZ-COMP-04)

With local accounts on, `az aks get-credentials --admin` gives a static cluster admin certificate to anyone with the Azure Kubernetes Service Cluster Admin role. It does not go through Entra, does not expire soon, and does not show who used it.

```bash
az aks update -g RG -n CLUSTER --enable-aad --enable-azure-rbac --disable-local-accounts
az aks show -g RG -n CLUSTER --query "{local:disableLocalAccounts,rbac:aadProfile.enableAzureRbac}"
```

Set an Entra admin group first so you do not lock yourself out.

### API server exposure (AZ-COMP-05)

A public API server is reachable by anyone who can find it. Use a private cluster or API Server VNet Integration with private access. If public access stays, set authorized IP ranges to the CI egress and admin networks only.

```bash
az aks update -g RG -n CLUSTER --api-server-authorized-ip-ranges 203.0.113.0/28
az aks show -g RG -n CLUSTER --query apiServerAccessProfile
```

### Workload identity and node exposure (AZ-COMP-06)

Pods should get Azure access through workload identity (federated credentials on a user assigned identity), not secrets in Kubernetes and not the node's kubelet identity. Pod managed identity is deprecated.

```bash
az aks update -g RG -n CLUSTER --enable-oidc-issuer --enable-workload-identity
az aks nodepool list -g RG --cluster-name CLUSTER --query "[].{n:name,publicIp:enableNodePublicIp}" -o table
```

Node pools should have no public IPs. Keep the kubelet identity's role assignments to AcrPull on the registry and what the node itself needs.

## Container registry (AZ-COMP-07)

The ACR admin user is a shared username and password with push and pull on the whole registry. Disable it and pull with the AKS kubelet identity or a workload's managed identity (AcrPull), push from CI with a federated identity (AcrPush).

```bash
az acr update -n REGISTRY --admin-enabled false
```

## App Service and Functions (AZ-COMP-08)

```bash
az webapp update -g RG -n APP --https-only true
az webapp config set -g RG -n APP --min-tls-version 1.2 --ftps-state Disabled
az webapp config show -g RG -n APP --query "{tls:minTlsVersion,ftps:ftpsState,remoteDebug:remoteDebuggingEnabled}"
```

Also turn off basic auth publishing credentials (FTP and SCM basic auth) and deploy with Entra ID. Use a managed identity for app access to Key Vault and storage, and Key Vault references for app settings instead of pasting secrets in.
