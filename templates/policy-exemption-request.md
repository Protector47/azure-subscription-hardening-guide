# Policy exemption request

One exemption per request. Attach to the change ticket.

| Field | Value |
| --- | --- |
| Requested by | |
| Ticket | |
| Assignment | e.g. p47-baseline |
| Definition reference id | e.g. storage-disable-shared-key |
| Control id | e.g. AZ-DATA-03 |
| Scope | resource or resource group id (never a whole subscription) |
| Category | Waiver / Mitigated |
| Expiry date | max 6 months from today |

## Why the control cannot be met now

What breaks if the policy applies. Name the client, service, or vendor.

## Compensating controls

What reduces the risk until the exemption expires. For example: private endpoint only, key rotation every 30 days, the matching alert enabled and routed.

## Plan to remove the exemption

Steps, owner, and target date.

## Approval

| Role | Name | Date |
| --- | --- | --- |
| Resource owner | | |
| Security | | |

Check after creation:

```bash
az policy exemption show --name EXEMPTION_NAME --scope SCOPE --query "{expires:expiresOn,category:exemptionCategory}"
```
