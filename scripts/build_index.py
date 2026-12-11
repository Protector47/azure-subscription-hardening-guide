"""Generate docs/control-index.md from controls/controls.yaml.

CI regenerates the file and fails if the committed copy differs.
"""
from catalog import DOMAINS, ROOT, domain_of, load

OUT = ROOT / "docs" / "control-index.md"
SCOPE_LABELS = {"tenant": "Tenant", "subscription": "Every subscription"}


def main():
    controls = load()
    lines = [
        "# Control index",
        "",
        "Generated from [controls/controls.yaml](../controls/controls.yaml) by `scripts/build_index.py`. Do not edit by hand.",
        "",
    ]
    counts = {s: sum(1 for c in controls if c["severity"] == s) for s in ("critical", "high", "medium")}
    automated = sum(1 for c in controls if c.get("check"))
    lines.append(
        f"{len(controls)} controls: {counts['critical']} critical, {counts['high']} high, {counts['medium']} medium. "
        f"{automated} have an automated check in `scripts/azure_readonly_check.py`."
    )
    lines.append("")
    lines.append(
        "Scope `Tenant` means it is set once at the tenant root or a management group. "
        "`Every subscription` means each subscription must pass on its own, even when a policy is inherited."
    )
    lines.append("")
    for key, name in DOMAINS.items():
        rows = [c for c in controls if domain_of(c["id"]) == key]
        if not rows:
            continue
        lines += [
            f"## {name}",
            "",
            "| ID | Control | Severity | Scope | Auto | Verify |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for c in rows:
            doc = c["doc"].replace("docs/", "")
            auto = f"`{c['check']}`" if c.get("check") else "manual"
            lines.append(
                f"| [{c['id']}]({doc}) | {c['title']} | {c['severity']} | {SCOPE_LABELS[c['scope']]} | {auto} | {c['verify']} |"
            )
        lines.append("")
    OUT.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    print(f"Wrote {OUT.relative_to(ROOT)} with {len(controls)} controls.")


if __name__ == "__main__":
    main()
