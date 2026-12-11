"""Validate the control catalog and its links to the docs and the check script.

Checks:
  - every control has the required fields with allowed values
  - ids are unique, well formed, and numbered without gaps per domain
  - the doc page exists and mentions the control id
  - every control id mentioned in docs/, templates/, or examples/ exists
  - every `check` names a function registered in azure_readonly_check.CHECKS,
    and every registered check is claimed by exactly one control
  - verify text has no unbalanced backticks and no '|' (it is rendered in a table)
"""
import re
import sys

from catalog import DOMAINS, FIELDS, ROOT, SCOPES, SEVERITIES, load
from azure_readonly_check import CHECKS

ID_RE = re.compile(r"^AZ-([A-Z]+)-(\d{2})$")
REF_RE = re.compile(r"\bAZ-(?:%s)-\d{2}\b" % "|".join(DOMAINS))


def main():
    errors = []
    controls = load()
    seen = {}
    numbers = {}
    claimed = {}
    for c in controls:
        cid = c.get("id", "<missing id>")
        for field in FIELDS:
            if not c.get(field):
                errors.append(f"{cid}: missing field '{field}'")
        m = ID_RE.match(cid)
        if not m:
            errors.append(f"{cid}: id does not match AZ-<DOMAIN>-NN")
            continue
        if m.group(1) not in DOMAINS:
            errors.append(f"{cid}: unknown domain {m.group(1)}")
        if cid in seen:
            errors.append(f"{cid}: duplicate id")
        seen[cid] = c
        numbers.setdefault(m.group(1), []).append(int(m.group(2)))
        if c.get("severity") not in SEVERITIES:
            errors.append(f"{cid}: severity must be one of {SEVERITIES}")
        if c.get("scope") not in SCOPES:
            errors.append(f"{cid}: scope must be one of {SCOPES}")
        doc = ROOT / c.get("doc", "")
        if not doc.is_file():
            errors.append(f"{cid}: doc {c.get('doc')} not found")
        elif cid not in doc.read_text(encoding="utf-8"):
            errors.append(f"{cid}: not mentioned in {c['doc']}")
        if len(c.get("title", "")) > 200:
            errors.append(f"{cid}: title longer than 200 characters")
        if c.get("verify", "").count("`") % 2:
            errors.append(f"{cid}: unbalanced backticks in verify")
        if "|" in c.get("verify", "") + c.get("title", ""):
            errors.append(f"{cid}: '|' breaks the index table")
        check = c.get("check")
        if check:
            if check not in CHECKS:
                errors.append(f"{cid}: check '{check}' is not in azure_readonly_check.CHECKS")
            elif CHECKS[check][0] != cid:
                errors.append(f"{cid}: check '{check}' is registered for {CHECKS[check][0]}")
            claimed[check] = cid

    for name in CHECKS:
        if name not in claimed:
            errors.append(f"check '{name}' is not referenced by any control")

    for domain, nums in numbers.items():
        if sorted(nums) != list(range(1, len(nums) + 1)):
            errors.append(f"{domain}: control numbers have gaps or are out of order: {sorted(nums)}")

    for folder in ("docs", "templates", "examples"):
        for path in sorted((ROOT / folder).rglob("*")):
            if not path.is_file() or path.name == "control-index.md":
                continue
            for ref in sorted(set(REF_RE.findall(path.read_text(encoding="utf-8")))):
                if ref not in seen:
                    errors.append(f"{path.relative_to(ROOT)}: references unknown control {ref}")

    if errors:
        print("\n".join(errors))
        print(f"\n{len(errors)} problem(s) found.")
        sys.exit(1)
    print(f"Catalog OK: {len(controls)} controls across {len(numbers)} domains, {len(CHECKS)} automated checks.")


if __name__ == "__main__":
    main()
