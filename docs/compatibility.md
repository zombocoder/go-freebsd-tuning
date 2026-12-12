# Compatibility

The planner is pure Go and runs on any OS. Capability capture and the
rules' kernel facts are per release:

| Release | Arch | Capture (native test vs sysctl(8)) | Rules verified |
|---|---|---|---|
| 15.1-RELEASE-p8 | amd64 | pass | 7 setting rules ([audit](rule-audit.md)) |
| 14.5-RELEASE | amd64 | CI | 7 setting rules ([audit](rule-audit.md)) |

On any other release a verified rule only recommends, and the plan carries
a `not-verified-for-release` issue. The audit evidence, with the sha256 of
each kernel source file read, is in `tests/results/<release>/amd64/`.

Recorded capabilities of the test host are in
[testdata/capabilities-15.1-amd64.json](../testdata/capabilities-15.1-amd64.json).
