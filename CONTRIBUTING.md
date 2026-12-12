# Contributing

Thanks for your interest in improving go-freebsd-tuning.

## Ground rules

- **The planner is pure.** `Calculate` never touches the system and
  gives the same plan for the same profile. Everything a rule may look at
  is in its `EvaluationContext`.
- **No guessed kernel facts.** A rule may be marked `verified` only with
  the kernel handler (file and function), the releases checked, the value
  range and the phase in its `References` and pull request. Until then it
  stays `unverified` and only recommends.
- **Unknown is an answer.** Missing input makes figures unknown or
  conservative, never invented; every default used is an `Assumption`.
- **Conservative by default.** Never lower a value, never change what is
  already sufficient, never treat link speed as capacity.
- **No cgo, no shell, no `os/exec`** in library code (`TestNoExecNoCgo`);
  every exported identifier has a doc comment (`TestAllExportedHaveDocs`).
- **Golden plans change only on purpose.** Run
  `go test -run TestGolden -update` and explain the new plan in the pull
  request.

## Running the tests

```sh
make fmt-check vet test-unit test-race   # test-race: Linux/macOS only
make test-fuzz FUZZTIME=30s
make remote T=test-unit TEST_HOST=<host> # FreeBSD: adds the capture oracle test
```

## Adding a rule

1. Write it as a `Rule` with complete `RuleMeta` (domain, keys,
   dependencies, risk, references) and `Verification: Unverified`.
2. Add tests with synthetic profiles covering need unknown, already
   sufficient, raise, read-only key and absent key.
3. To mark it verified, cite the kernel source for each release in
   `MinOSRelDate`..`MaxOSRelDate` and add the evidence to `tests/results/`.

## Pull requests

Keep changes focused. Update `CHANGELOG.md` and, when you change what is
covered, `FEATURES.md`. CI must be green.
