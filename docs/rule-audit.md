# Rule audit

A rule may change a system only when it is `verified` for the target's
release: its kernel handler, accepted range, write phase and side effects
were read in that release's source. Elsewhere it only recommends. This
file is the record of that reading; `tests/results/<release>/amd64/` holds
the same facts with the sha256 of each source file read.

Audited releases: **FreeBSD 14.5** (`releng/14.5`, `__FreeBSD_version`
1405000) and **FreeBSD 15.1** (`/usr/src` of 15.1-RELEASE-p8). The
handlers below are identical in both; line numbers are given as 14.5 / 15.1.

To re-audit for a new release: read the same functions, record the
differences, update this file and the results JSON, and add the release to
`auditedReleases` in `catalog.go`.

## Verified rules

| Rule | Parameter | Declaration and handler | What the kernel accepts | Phase used |
|------|-----------|-------------------------|-------------------------|------------|
| `fd.maxfiles` | `kern.maxfiles` | `kern_descrip.c` `SYSCTL_INT(..., CTLFLAG_RWTUN \| CTLFLAG_NOFETCH)`; boot value in `subr_param.c:init_param2` (278 / 274) | any int at runtime. At boot the loader value is clamped to 64 per MB of RAM (`maxfiles_clamp`), so a large value must be set at runtime | runtime |
| `fd.maxfilesperproc` | `kern.maxfilesperproc` | `kern_descrip.c` `SYSCTL_INT(..., CTLFLAG_RWTUN \| CTLFLAG_NOFETCH)`; boot default `maxfiles / 10 * 9` | any int; the planner keeps it at or below `kern.maxfiles` | runtime |
| `sockets.maxsockets` | `kern.ipc.maxsockets` | `uipc_socket.c:sysctl_maxsockets` (762 / 767), `CTLTYPE_INT \| CTLFLAG_RWTUN`; `init_maxsockets` sets `imax(maxsockets, maxfiles)` | increases only, and at most `kern.maxfiles` (else `EINVAL`); the plan raises `kern.maxfiles` first | runtime, undone by reboot only |
| `sockets.soacceptqueue` | `kern.ipc.soacceptqueue` | `uipc_socket.c:sysctl_somaxconn` (247 / 250), `CTLTYPE_UINT \| CTLFLAG_RW \| CTLFLAG_VNET` | `1 .. UINT_MAX/3`; per VNET (a jail with its own stack has its own value); not a loader tunable | runtime |
| `mbuf.nmbclusters` | `kern.ipc.nmbclusters`, `kern.ipc.nmbufs` | `kern_mbuf.c:sysctl_nmbclusters` (207), `sysctl_nmbufs` (296), `tunable_mbinit` (153), all `CTLFLAG_RWTUN` | increases only; an increase of clusters is refused while `nmbufs < nmbclusters + nmbjumbop + nmbjumbo9 + nmbjumbo16` (current pools). Every cluster needs an mbuf, so the plan raises `nmbufs` to the new clusters plus the jumbo pools first | runtime, undone by reboot only; medium risk (wired kernel memory) |
| `tcp.tcbhashsize` | `net.inet.tcp.tcbhashsize` | `tcp_subr.c` `SYSCTL_INT(..., CTLFLAG_RDTUN)`; `tcp_init` (1533 / 1477) | loader only. A non-power of two is clipped down, with a minimum of 16; 0 means automatic. The plan proposes a power of two of at least 16 | loader, reboot |
| `tcp.sockbuf_max` | `net.inet.tcp.sendbuf_max`, `net.inet.tcp.recvbuf_max`, `kern.ipc.maxsockbuf` | `tcp_output.c` / `tcp_input.c` `SYSCTL_INT(..., CTLFLAG_VNET \| CTLFLAG_RW)`; `uipc_sockbuf.c:sysctl_handle_sb_max` (633 / 624), `CTLTYPE_ULONG \| CTLFLAG_RW` | buffer ceilings: any int, per VNET. `maxsockbuf`: at least `MSIZE + MCLBYTES` (else `EINVAL`); the planner never proposes less | runtime |

## Not verified

Advisory rules never change anything, so they stay `unverified`:
`netisr.defaults`, `nic.queues`, `pf.state_limit` (the PF state limit is
applied by the PF configuration owner), `tls.capability`, `ha.sizing`,
`mgmt.access`.

## Notes for operators

- Parameters marked "undone by reboot only" cannot be lowered at runtime.
  The plan reports this as reversibility `reboot`.
- `kern.ipc.soacceptqueue`, `net.inet.tcp.sendbuf_max` and
  `net.inet.tcp.recvbuf_max` are per VNET: the value read and written is
  that of the calling process's network stack.
- The planner orders settings by phase and then by rule dependency, so
  `sysctl.conf` written by `Export` applies `kern.maxfiles` before
  `kern.ipc.maxsockets` and `kern.ipc.nmbufs` before
  `kern.ipc.nmbclusters`.
