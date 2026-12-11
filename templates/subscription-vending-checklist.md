# Subscription vending checklist

Fill in one per new subscription. The IaC that creates subscriptions should do most of this. The list is for checking that it did.

| Field | Value |
| --- | --- |
| Subscription name | |
| Subscription id | |
| Management group | prod / nonprod / sandbox |
| Business owner | |
| Technical owner group | |
| Data classification | |
| Ticket | |

## Placement and policy

- [ ] Subscription created under the target management group, not Tenant Root Group (AZ-GOV-01)
- [ ] Baseline initiative inherited, enforcement mode Default (AZ-GOV-04)
- [ ] Allowed locations match the data classification (AZ-GOV-05)

## Access

- [ ] Owner assignments: platform owners group (PIM) and break glass only (AZ-IAM-01, AZ-IAM-02)
- [ ] App team groups get Contributor or narrower at resource group scope, through PIM for prod
- [ ] Deployment identity is a user assigned managed identity with a federated credential pinned to repo and environment (AZ-IAM-07)
- [ ] Deployment identity has no Owner or User Access Administrator (AZ-IAM-08)

## Logging and detection

- [ ] Activity Log diagnostic setting to the central workspace (AZ-LOG-01)
- [ ] Resource diagnostic policies inherited (AZ-LOG-04)
- [ ] Defender plans on for prod (AZ-DET-01)
- [ ] Security contact set (AZ-DET-02)
- [ ] Continuous export configured (AZ-DET-04)

## Network

- [ ] Spoke VNet peered to the hub, address space from IPAM
- [ ] Route table with 0.0.0.0/0 to the firewall on every workload subnet (AZ-NET-04)
- [ ] NSG on every subnet (AZ-NET-05)
- [ ] Private DNS resolution through the hub zones (AZ-NET-03)

## Sign off

Run `python scripts/azure_readonly_check.py --subscription SUB_ID` and attach the output.

| Role | Name | Date |
| --- | --- | --- |
| Platform engineer | | |
| Security reviewer | | |
