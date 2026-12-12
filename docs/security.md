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
- **Approved apply only.** `Apply` writes nothing unless
  `ApplyOptions.ApprovedDigest` equals the plan's `Digest` (sha256 of its
  content), so the approver names the exact plan they read and an edited
  plan is refused. `CheckPlan` re-checks every change against the
  catalog: the rule exists, owns the key, is verified for the release,
  the risk is within the plan's constraints, the value is an integer
  raise. Dry runs need no approval and write nothing.
- **Plans are bound** to a host (sha256 of `kern.hostuuid`, the UUID is
  never stored), a release (`kern.osreldate`) and a hardware fingerprint;
  `Apply` refuses a plan made elsewhere, and a plan whose values changed
  since planning (stale). Each write is guarded against concurrent
  change and read back; on failure the call restores what it wrote where
  the kernel allows, and reports every outcome with recovery steps.
  Apply is not a transaction.
- **Runtime only.** `Apply` never writes loader tunables, PF, interfaces
  or process limits, and never restarts anything. Parameters the kernel
  only raises (`kern.ipc.maxsockets`, `kern.ipc.nmbclusters`) are undone
  by a restart.
- **Plan files are read in canonical form only.** `ParsePlan` refuses
  duplicate keys, keys in another case or order, and other encodings of
  the same values, so the plan read is exactly the plan whose digest was
  approved, whatever another JSON reader would make of the file.
- **Boot files.** `Install` needs the same digest approval as `Apply`
  and writes only under an explicit absolute root; `/` needs
  `InstallOptions.LiveRoot` and the running system's state, which must
  match the plan's host, release and hardware. It refuses symbolic links on the
  path, files it does not own and malformed managed blocks, keeps every
  line outside its block, can require the reviewed file hashes, and
  writes through a temporary file, fsync, rename and directory fsync.
- **Benchmarks are evidence.** Imported results are validated and kept
  apart from the computed budget; comparisons refuse unlike workloads.
- **Redaction.** Use `hwctl discover --json --redact` for inventories
  attached to issues.
