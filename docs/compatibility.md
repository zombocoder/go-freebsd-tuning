# Compatibility

The planner is pure Go and runs on any OS. Capability capture and the
rules' kernel facts are per release:

| Release | Arch | Capture (native test vs sysctl(8)) | Rules verified |
|---|---|---|---|
| 15.1-RELEASE-p8 | amd64 | pass | none yet (M2) |
| 14.5-RELEASE | amd64 | CI | none yet (M2) |

Recorded capabilities of the test host are in
[testdata/capabilities-15.1-amd64.json](../testdata/capabilities-15.1-amd64.json).
