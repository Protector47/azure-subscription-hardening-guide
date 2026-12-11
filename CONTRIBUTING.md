# Contributing

Pull requests are welcome, especially from people who run Azure tenants and subscriptions in production.

## Good contributions

- A setting, alias, or CLI flag that changed, with a link to the Microsoft Learn page
- Verify commands that are faster or more reliable than the current ones
- Policy definitions you have assigned in a real tenant, with what broke and how you fixed it
- Alert queries you have tested against real AzureActivity or Entra logs, with the baseline volume you saw
- Checks for `scripts/azure_readonly_check.py` that use only list or show calls, with fixture tests
- Corrections where a control is wrong, weak, or causes outages you have seen

## Adding a control

1. Add it to `controls/controls.yaml` with the next number in its domain. Fill every field.
2. Explain it in the doc page named in `doc`, and mention the control id on that page.
3. If you add an automated check, register it in `CHECKS` in `scripts/azure_readonly_check.py` with the control id and the snapshot keys it reads, set `check:` on the control, and add pass and fail cases to the fixtures in `tests/`.
4. Run the checks below and commit the regenerated `docs/control-index.md`.

## Adding a policy definition

1. Add `policies/definitions/NAME.json` with `name` equal to the file name, an `effect` parameter that allows Disabled, and `metadata.controls`.
2. Add it to the initiative in `policies/initiative/`.
3. Add allow and deny cases to `tests/test_policies.py`.
4. Test it in a sandbox management group with DoNotEnforce before opening the PR, and say so in the PR.

## Out of scope

This repo is for people hardening Azure environments they own. Tools or steps for enumerating, accessing, or testing tenants or subscriptions you do not control will not be merged. The check script must stay read only.

Use placeholder values: subscription and tenant ids `00000000-0000-0000-0000-000000000000`, domain `example.com`, resource names starting with `example` or a type prefix like `kv-`, `sql-`, `rg-`. Never commit real ids, principal names, or exported logs.

## Checks

```bash
pip install -r requirements.txt
python scripts/validate_controls.py
python scripts/validate_policies.py
python scripts/build_index.py && git diff --exit-code docs/control-index.md
python -m pytest -q
npx markdownlint-cli2 "**/*.md"
bash scripts/check-style.sh
shellcheck scripts/*.sh
```

## Style

- Short, direct sentences. Write like notes for your own team.
- No em dashes or en dashes as punctuation. Use commas, periods, or parentheses.
- Every control has a verify step someone can actually run.
