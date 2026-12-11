# 04. Network

Network controls in Azure fail in two ways. A VM gets a public IP and an NSG rule that allows RDP from anywhere, usually "just for today". Or a PaaS service keeps its public endpoint open because private endpoints were planned for later. Both are easy to find and easy to fix, which is why they are first.

Controls on this page: AZ-NET-01 to AZ-NET-08.

## No SSH or RDP from the internet (AZ-NET-01)

```bash
az network nsg list --query "[].{nsg:name,rules:securityRules[?access=='Allow' && direction=='Inbound'].{n:name,src:sourceAddressPrefix,srcs:sourceAddressPrefixes,port:destinationPortRange,ports:destinationPortRanges}}" -o json
```

Look for source `*`, `Internet`, or `0.0.0.0/0` with a port or range covering 22 or 3389. The read only check handles ranges such as `20-25` and port lists.

`nsg-deny-internet-admin-ports` denies the obvious cases when a rule is written as its own resource. It does not parse port ranges or rules defined inline in the NSG body, which is how Bicep and Terraform often write them. That gap is why the alert and the check exist.

Defender for Servers adds just in time VM access, which opens the port for one source IP for a few hours. Use that or Bastion. Nothing else.

## No public IPs on VMs (AZ-NET-02)

`nic-deny-public-ip` denies public IPs on NICs. Exempt the few appliances that need one (third party firewalls, some gateways) by resource, with an expiry.

```bash
az network nic list --query "[?ipConfigurations[?publicIPAddress]].name" -o tsv
```

Admin access goes through Azure Bastion, Standard SKU or above if you want native client support (`az network bastion ssh`). Outbound goes through the firewall (AZ-NET-04) or a NAT gateway.

## Private DNS (AZ-NET-03)

Private endpoints only work if name resolution returns the private IP. When each spoke creates its own `privatelink.blob.core.windows.net` zone, resolution breaks across spokes and teams fix it by turning public access back on.

Keep all privatelink zones in the connectivity subscription, linked to the hub VNet, and use the built in "Configure private DNS zones" deployIfNotExists policies so each new private endpoint registers in the central zone. Deny creation of privatelink zones in landing zone subscriptions.

```bash
az network private-dns zone list --query "[?starts_with(name, 'privatelink')].name" -o tsv
```

Run in each spoke. Should return nothing.

## Egress through the firewall (AZ-NET-04)

Every workload subnet gets a route table with `0.0.0.0/0` to the firewall private IP. The firewall allows outbound by FQDN to what each workload actually needs. This is what turns "the VM was compromised" into "the VM was compromised and could not reach the attacker's server".

```bash
az network route-table list --query "[].{rt:name,routes:routes[?addressPrefix=='0.0.0.0/0'].{hop:nextHopType,ip:nextHopIpAddress}}" -o json
```

Default outbound access for new VMs is being retired, so new subnets need an explicit egress path anyway. Set `defaultOutboundAccess` to false on subnets now so nothing quietly depends on it.

## NSG on every subnet (AZ-NET-05)

Associate an NSG with each subnet, even when the firewall filters traffic. NSGs stop lateral movement inside a VNet, which the firewall never sees. Some platform subnets reject or do not need an NSG: GatewaySubnet, AzureFirewallSubnet, AzureFirewallManagementSubnet, and RouteServerSubnet. AzureBastionSubnet supports one only with a specific rule set, so the check skips it.

## WAF in front of web apps (AZ-NET-06)

Public HTTP apps go behind Application Gateway WAF v2 or Front Door Premium with a managed rule set, in Prevention mode. Detection mode is for the first two weeks of tuning only.

```bash
az network application-gateway waf-policy list --query "[].{n:name,mode:policySettings.mode,state:policySettings.state}" -o table
az network front-door waf-policy list --resource-group rg-edge --query "[].{n:name,mode:policySettings.mode}" -o table
```

Lock the origin so it only accepts traffic from the WAF (Front Door service tag plus the `X-Azure-FDID` header check, or a private link origin). A WAF you can route around does nothing.

## DDoS protection (AZ-NET-07)

Azure gives basic infrastructure protection to every public IP. DDoS Network Protection adds adaptive tuning, attack telemetry, and cost protection. It is priced per protected plan, so apply it to VNets with public endpoints that the business needs up, not everywhere.

## App Service inbound (AZ-NET-08)

App Service and Function Apps are public by default. Restrict them with access restrictions (allow only the WAF or the Front Door service tag) or a private endpoint with public network access disabled. Check the `scm` site too. It hosts Kudu and deployment endpoints, and by default it does not always share the main site rules.

```bash
az webapp config access-restriction show --resource-group rg-orders --name app-orders-web
```

Look at `ipSecurityRestrictionsDefaultAction`, `scmIpSecurityRestrictionsDefaultAction`, and `scmIpSecurityRestrictionsUseMain`.
