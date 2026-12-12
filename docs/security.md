# Security model

- **Planning changes nothing.** `Calculate` and `Explain` do not access
  the system. `Capture` only reads sysctls.
- **Untrusted profiles.** Profiles are parsed strictly (unknown fields
  rejected by `tuningctl`), bounded field by field, and all arithmetic is
  overflow-checked; the planner is fuzzed. Profiles cannot inject rules
  or expressions: rules are compiled Go in a versioned catalog.
- **No silent writes.** Unverified rules, risky changes and reboot-only
  changes are recommendations. Conflicts cancel. The PF state limit and
  process limits are always recommendations for their owners.
- **Plans are bound** to a hardware fingerprint and a content-addressed
  ID, so a future apply can refuse a plan made for other hardware or
  from other inputs.
- **Redaction.** Use `hwctl discover --json --redact` for inventories
  attached to issues.
