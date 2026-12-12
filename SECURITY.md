# Security Policy

## Supported versions

Security fixes are made on the `main` branch and released as a new version
of the latest release (currently 0.x).

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them
privately through GitHub:
[Report a vulnerability](https://github.com/zombocoder/go-freebsd-tuning/security/advisories/new).

Please include what you can of the following:

- the affected function and the commit you tested;
- the FreeBSD version (`freebsd-version -ku`) and the architecture;
- a minimal program or the steps that reproduce the problem;
- the expected impact, for example a plan that proposes an unsafe or
  out-of-range value, a profile that crashes or exhausts the planner, or
  an export that injects extra configuration.

You should get a first response within a week. When a fix is available,
the advisory is published with credit to the reporter unless you prefer
otherwise.

## Scope

The planner, its rule catalog, capability capture and `tuningctl`. See
[docs/security.md](docs/security.md) for the threat model.
