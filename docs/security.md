# Security model

- **Planning changes nothing.** `Calculate` and `Explain` do not access
  the system. `Capture` only reads sysctls.
- **Untrusted profiles.** Profiles (JSON or YAML) are parsed strictly by
  `ParseProfile`: unknown fields, duplicate keys and trailing data are
  rejected, documents are capped at 16 MiB and YAML aliases are bounded.
  Values are bounded field by field, and all arithmetic is
  overflow-checked; the planner is fuzzed. Profiles cannot inject rules
  or expressions: rules are compiled Go in a versioned catalog.
- **Safe export.** `Export` writes only integer values with validated
  names; comments are reduced to one line of printable ASCII, so text in
  a plan cannot add a line to `loader.conf` or `sysctl.conf`. Review the
  output before installing it.
- **No silent writes.** Rules not verified for the target release, risky changes and reboot-only
  changes are recommendations. Conflicts cancel. The PF state limit and
  process limits are always recommendations for their owners.
- **Plans are bound** to a hardware fingerprint and a content-addressed
  ID, so a future apply can refuse a plan made for other hardware or
  from other inputs.
- **Redaction.** Use `hwctl discover --json --redact` for inventories
  attached to issues.
