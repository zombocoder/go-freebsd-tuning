# Compatibility

The planner is pure Go and runs on any OS. Capability capture and the
rules' kernel facts are per release:

| Release | Arch | Capture (native test vs sysctl(8)) | Rules verified | Live apply (`make test-live`) |
|---|---|---|---|---|
| 15.1-RELEASE-p8 | amd64 | pass | 7 setting rules ([audit](rule-audit.md)) | pass (bare metal, em) |
| 14.5-RELEASE | amd64 | CI | 7 setting rules ([audit](rule-audit.md)) | not run |

`make test-live` raises `kern.ipc.soacceptqueue` through a real plan,
verifies it, checks a repeat is a no-op and a drifted value is refused,
and restores the old value. Run it as root on test hosts only.

On any other release a verified rule only recommends, and the plan carries
a `not-verified-for-release` issue. The audit evidence, with the sha256 of
each kernel source file read, is in `tests/results/<release>/amd64/`.

Recorded capabilities of the test host are in
[testdata/capabilities-15.1-amd64.json](../testdata/capabilities-15.1-amd64.json).
