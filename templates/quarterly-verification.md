# Quarterly verification

One per subscription per quarter. Keep it with the snapshot from the check script.

| Field | Value |
| --- | --- |
| Subscription | |
| Quarter | |
| Reviewer | |
| Snapshot file | |

## Automated

Run:

```bash
python scripts/azure_readonly_check.py --subscription SUB_ID \
  --break-glass BREAK_GLASS_OBJECT_ID --allow-sp IAC_OBJECT_ID --save SNAPSHOT.json
```

- [ ] Zero FAIL, or each FAIL has a ticket
- [ ] Each WARN reviewed and noted below
- [ ] No SKIP caused by missing permissions

## Manual controls

Tenant level items are done once per quarter for the whole tenant, not per subscription.

- [ ] AZ-GOV-01 no subscriptions under Tenant Root Group (tenant)
- [ ] AZ-GOV-02 root scope and root group assignments match the approved list (tenant)
- [ ] AZ-GOV-07 locks present on the listed resources
- [ ] AZ-IAM-05 delegated RBAC Administrator assignments have conditions
- [ ] AZ-IAM-07 federated credential subjects pinned to repo and environment
- [ ] AZ-IAM-10 access review completed and applied (tenant)
- [ ] AZ-LOG-02 retention 365 days or more on security tables (tenant)
- [ ] AZ-LOG-04 no noncompliant diagnostic settings
- [ ] AZ-LOG-06 flow logs on production VNets
- [ ] AZ-NET-04 egress through the firewall
- [ ] AZ-NET-06 WAF policies in Prevention mode
- [ ] AZ-DATA-10 backup vault immutability and Resource Guard in place, restore tested
- [ ] AZ-DET-03 alert rules enabled and routed, one test fired this quarter

## Notes

| Item | Finding | Ticket |
| --- | --- | --- |
| | | |
