# What Compose 2.32.4 and Engine 27.4 do with a service's hardening keys

Measured on 2026-12-22 (Docker Compose 2.32.4, Engine 27.4.0 on colima, macOS; a Linux VM with 2007628 KB of memory).
`hardening.py` writes one fresh project per case (the cached `swift:6.0` image, `pull_policy: never`, a run token in
every project name, `PATH` and `HOME` only), runs `docker compose config --format json`, then `docker compose up -d`
(or `create`), reads `HostConfig` and `State` with `docker inspect`, and reads back a probe the service ran: its uid,
gid and groups, `CapEff`/`CapBnd`, `NoNewPrivs` and seccomp mode from `/proc/self/status`, which paths it could write,
whether it could bind port 80, and what `/tmp` and `/dev/shm` were. Three cases run a long-lived container and use
`docker compose exec` and `docker compose restart`. It writes `hardening.json`; the case names below are its keys.
The keys covered: `read_only`, `tmpfs`, `cap_add`, `cap_drop`, `privileged`, `security_opt` (`no-new-privileges`),
`user` and `group_add`. The oracle ran three times: the 52 cases of the first run gave the same results in all three, the 2 cases added in the second run (`userUnknownUid`, `userUnknownUidGroup`) the same in runs 2 and 3, and the 2 remount cases (`privilegedRemount`, `readOnlyRemount`) ran once, in run 3. `hardening.json` is run 3.

| # | Fact | Measured | Cases |
|---|------|----------|-------|
| 1 | With none of these keys a service runs as root with Docker's default 14 capabilities: `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `SETGID`, `SETUID`, `SETPCAP`, `NET_BIND_SERVICE`, `NET_RAW`, `SYS_CHROOT`, `MKNOD`, `AUDIT_WRITE`, `SETFCAP`. `NET_ADMIN`, `SYS_ADMIN`, `SYS_PTRACE` and the other 24 are **not** in it: root in a container does not have every capability. | true | `baseline` |
| 2 | `read_only: true` makes the container's root filesystem read-only for every user, root included: writes to `/`, `/etc`, `/run` and `/etc/hosts` fail (`Read-only file system`). | true | `readOnly` |
| 3 | Under `read_only: true`, `/tmp` is **not** writable unless something is mounted there (`tmpfs: - /tmp`, or a volume). `/dev/shm` stays writable: Docker mounts it as its own 64 MB tmpfs. | true | `readOnly`, `readOnlyTmpfs` |
| 4 | Named volumes stay writable under `read_only: true`: the key covers the root filesystem only. | true | `readOnlyVolume` |
| 5 | `read_only: true` also holds for `docker compose exec`, with `-u root` too: without `SYS_ADMIN`, `mount -o remount,rw /` fails. A `privileged: true` container starts read-only as well (a plain write fails), but its root **can** remount `/` read-write and then write: `read_only` does not protect a privileged container. | true | `execReadOnly`, `readOnlyRemount`, `privilegedReadOnly`, `privilegedRemount` |
| 6 | A `tmpfs:` mount is `noexec` by default: a binary copied there could not run; `- /tmp:exec` allowed it. The short syntax takes options after a colon (`- /tmp:size=8m,mode=1777` gave an 8 MB `/tmp`), and a single string (`tmpfs: /tmp`) works too. | true | `readOnlyTmpfs`, `tmpfsExecOption`, `tmpfsSized`, `tmpfsString` |
| 7 | A `tmpfs:` mount without `size=` is neither unlimited nor 64 MB: it got half of the Docker host's memory (1003812 KB on a VM with 2007628 KB). | true | `readOnlyTmpfs` |
| 8 | A tmpfs is emptied by `docker compose restart`; a file written to the container's own filesystem survives the restart. | true | `restartTmpfs` |
| 9 | `cap_drop: [ALL]` leaves root with no capabilities: `chown` fails, and root can no longer write a file whose permission bits shut it out (`DAC_OVERRIDE` is gone). Root can still write files and directories it owns (`touch /x` worked). | true | `capDropAll`, `capDropChown` |
| 10 | Binding a port below 1024 needs neither root nor `NET_BIND_SERVICE` on Docker's default network: the Engine sets `net.ipv4.ip_unprivileged_port_start=0` in the container, and both a non-root `user:` and root after `cap_drop: [ALL]` bound port 80. | true | `capDropAll`, `userNumeric` |
| 11 | `cap_drop: [ALL]` with `cap_add: [NET_BIND_SERVICE]` leaves exactly `NET_BIND_SERVICE`: `cap_add` is applied after the drop. | true | `capDropAllAddBind`, `capDropAllAddChown` |
| 12 | When `cap_add` and `cap_drop` name the same capability, `cap_add` wins: the capability is kept. | true | `capAddAndDropSame` |
| 13 | Capability names work with or without the `CAP_` prefix and in either case (`NET_ADMIN`, `CAP_NET_ADMIN`, `net_admin`, `all`). | true | `capAddPrefix`, `capAddLower`, `capDropAllLower` |
| 14 | `cap_add` and `cap_drop` must be lists: `cap_add: NET_ADMIN` is refused by Compose (`services.s.cap_add must be a list`). | true | `capAddString` |
| 15 | `docker compose config` does **not** check capability names or `security_opt` values: it passed `NET_FOO` and `no_new_privileges:true`; the Engine refused them when creating the container (`invalid CapAdd: unknown capability: "CAP_NET_FOO"`, `invalid --security-opt 2`). | true | `capAddUnknown`, `capAddUnknownCreate`, `nnpUnderscore`, `nnpUnderscoreCreate`, `nnpTypo`, `nnpTypoCreate` |
| 16 | `cap_add: [ALL]` is **not** `privileged: true`: it gave all 41 capabilities, but seccomp stayed on, `/dev` kept its 15 entries and `/sys` stayed read-only. | true | `capAddAll`, `privileged` |
| 17 | `privileged: true` gives all 41 capabilities, turns seccomp off, exposes the host's devices (189 entries in `/dev` against 15) and mounts `/sys` read-write. | true | `privileged` |
| 18 | `cap_drop` has no effect on a privileged container: with `cap_drop: [ALL]` it still had all 41 capabilities. | true | `privilegedCapDrop` |
| 19 | `cap_add` and `privileged: true` give a non-root `user:` no capabilities: its effective set was empty (only the bounding set grew). | true | `userCapAdd`, `privilegedUser` |
| 20 | `security_opt: [no-new-privileges:true]` sets `NoNewPrivs` to 1; it does **not** drop root's capabilities (still the 14). `no-new-privileges`, `no-new-privileges:true` and `no-new-privileges=true` all set it; `no-new-privileges:false` leaves it off. | true | `nnpColonTrue`, `nnpBare`, `nnpEquals`, `nnpFalse`, `nnpUser` |
| 21 | `no_new_privileges:true` (underscores) and `no-new-privilege:true` (singular) are refused by the Engine when the container is created (`invalid --security-opt 2`). | true | `nnpUnderscore`, `nnpTypo` |
| 22 | `- no-new-privileges: true` (a space after the colon) is a YAML mapping, and Compose refuses it (`security_opt.0 must be a string`). There is no `no_new_privileges:` service key either (`Additional property no_new_privileges is not allowed`). | true | `nnpMapping`, `nnpServiceKey` |
| 23 | A numeric `user:` does not need an entry in the image's `/etc/passwd`: `user: "4321"` ran as uid 4321 with gid 0. | true | `userUnknownUid`, `userUnknownUidGroup` |
| 24 | A user **name** in `user:` must exist in the image: `user: appuser` passed `create`, and the container failed to start (`unable to find user appuser: no matching entries in passwd file`). | true | `userName`, `userNameCreate` |
| 25 | `user: 1000` (an unquoted number) is refused by Compose (`services.s.user must be a string`); `user: "1000"` and `user: 1000:1000` work. | true | `userBareInt`, `userBarePair`, `userNumeric` |
| 26 | `docker compose exec` runs as the service's `user:` by default; `-u root` (or `-u 0`) runs as root. | true | `execUser` |
| 27 | A new named volume mounted at a path the image does not have is owned by root (`0:0`), not by the service's `user:`: uid 1000 could not write to it. | true | `userVolume` |
| 28 | `user: "1000:1000"` replaces the image user's supplementary groups: `id -G` gave only `1000`, while `user: "1000"` gave `1000` and the user's nine other groups. `group_add` adds groups. | true | `userNumericGroup`, `userNumeric`, `groupAdd` |

Not measured, so the kit stays silent: seccomp and AppArmor profiles, SELinux labels, userns-remap and rootless
Docker (they depend on the host); `network_mode: host`; `sysctls`, `ulimits`, `pids_limit`, `init`; `docker run`
flags (the same Engine, but the kit reads Compose); Dockerfile `USER`; which user names an image has; Podman,
Kubernetes `securityContext`, Swarm and Compose v1.
