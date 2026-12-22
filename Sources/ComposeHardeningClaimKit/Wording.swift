/// The sentences the kit writes for a wrong claim.
enum Wording {
    static func fact(_ fact: HardeningFact) -> String {
        switch fact {
        case .rootHasAllCapabilities:
            "Root in a container gets Docker's default 14 capabilities, not all of them: `NET_ADMIN`, `SYS_ADMIN`, "
                + "`SYS_PTRACE` and the rest are left out unless `cap_add` adds them."
        case .readOnlyBlocksRoot, .readOnlyBypassed:
            "`read_only: true` makes the root filesystem read-only for every user, root included, and it holds for "
                + "`docker compose exec -u root` too: without `SYS_ADMIN` a remount fails."
        case .privilegedUndoesReadOnly:
            "`read_only: true` does not protect a `privileged: true` container: a plain write fails, but its root can "
                + "`mount -o remount,rw /` and then write."
        case .readOnlyKeepsTmp:
            "Under `read_only: true`, `/tmp` is read-only as well: mount a tmpfs there (`tmpfs: - /tmp`) or a volume "
                + "if the app writes to it."
        case .readOnlyKeepsShm:
            "`/dev/shm` stays writable under `read_only: true`: Docker mounts it as its own 64 MB tmpfs."
        case .readOnlyCoversVolumes:
            "`read_only: true` covers the root filesystem only: named volumes stay writable (a mount's own `:ro` "
                + "makes it read-only)."
        default:
            tmpfs(fact)
        }
    }

    static func tmpfs(_ fact: HardeningFact) -> String {
        switch fact {
        case .tmpfsExecutable:
            "A `tmpfs:` mount is `noexec` by default; add `exec` (`- /tmp:exec`) to run binaries from it."
        case .tmpfsShortTakesOptions:
            "The short `tmpfs:` syntax takes options after a colon: `- /tmp:size=64m,mode=1777` works."
        case .tmpfsHalfMemory:
            "A `tmpfs:` without `size=` is capped at half of the Docker host's memory: it is neither unlimited nor "
                + "64 MB (that is `/dev/shm`)."
        case .tmpfsSurvivesRestart:
            "A tmpfs is emptied by `docker compose restart`; only the container's own filesystem keeps its files."
        default:
            capabilities(fact)
        }
    }

    static func capabilities(_ fact: HardeningFact) -> String {
        switch fact {
        case .capDropAllStripsRoot:
            "After `cap_drop: [ALL]` root has no capabilities: `chown` fails and root cannot override file "
                + "permissions any more (it can still write files it owns)."
        case .lowPortsNeedPrivilege:
            "On Docker's default network a port below 1024 needs neither root nor `NET_BIND_SERVICE`: the Engine sets "
                + "`net.ipv4.ip_unprivileged_port_start=0` in the container, so a non-root user can bind port 80."
        case .capAddAfterDropAll:
            "`cap_add` is applied after `cap_drop: [ALL]`: dropping all and adding `NET_BIND_SERVICE` leaves exactly "
                + "`NET_BIND_SERVICE`, whatever the order of the keys."
        case .dropBeatsAdd:
            "When `cap_add` and `cap_drop` name the same capability, `cap_add` wins and the capability is kept."
        case .capNamesFlexible:
            "Capability names work with or without the `CAP_` prefix and in either case (`NET_ADMIN`, "
                + "`CAP_NET_ADMIN`, `net_admin`)."
        case .capListsRequired:
            "`cap_add` and `cap_drop` take a list: `cap_add: NET_ADMIN` is refused (\"must be a list\"); write "
                + "`cap_add: [NET_ADMIN]`."
        case .configChecksValues:
            "`docker compose config` does not check capability names or `security_opt` values; the Engine refuses a "
                + "bad one when it creates the container (\"unknown capability\", \"invalid --security-opt\")."
        default:
            privileges(fact)
        }
    }

    static func privileges(_ fact: HardeningFact) -> String {
        switch fact {
        case .capAddAllIsPrivileged:
            "`cap_add: [ALL]` is not `privileged: true`: it adds every capability, but seccomp stays on, the host's "
                + "devices stay hidden and `/sys` stays read-only."
        case .privilegedDisablesSeccomp:
            "`privileged: true` gives every capability, turns seccomp off, exposes the host's devices in `/dev` and "
                + "mounts `/sys` read-write."
        case .capDropLimitsPrivileged:
            "`cap_drop` has no effect on a `privileged: true` container: it keeps every capability."
        case .capsReachNonRoot:
            "`cap_add` and `privileged: true` give a non-root `user:` no effective capabilities; they only widen the "
                + "bounding set."
        default:
            users(fact)
        }
    }

    static func users(_ fact: HardeningFact) -> String {
        switch fact {
        case .noNewPrivilegesDropsCaps:
            "`no-new-privileges` does not drop any capability: root keeps the default set. It only stops a process "
                + "gaining privileges through setuid binaries; use `cap_drop` to drop capabilities."
        case .noNewPrivilegesSpellings:
            "`no-new-privileges`, `no-new-privileges:true` and `no-new-privileges=true` all set it; only "
                + "`no-new-privileges:false` leaves it off."
        case .underscoreSpellingAccepted:
            "`no_new_privileges:true` (underscores) is refused by the Engine (\"invalid --security-opt\"); the "
                + "option is spelled `no-new-privileges:true`."
        case .mappingFormAccepted:
            "`- no-new-privileges: true` (with a space) is a YAML mapping, and Compose refuses it (\"must be a "
                + "string\"); there is no `no_new_privileges:` service key either. Write `- no-new-privileges:true`."
        case .numericUserNeedsPasswd:
            "A numeric `user:` needs no entry in the image's `/etc/passwd`: `user: \"4321\"` runs as uid 4321 "
                + "(gid 0 unless you give one)."
        case .namedUserNeedsPasswd:
            "A user name in `user:` must exist in the image; otherwise the container fails to start (\"unable to "
                + "find user\")."
        case .bareNumberUserAccepted:
            "`user: 1000` unquoted is refused by Compose (\"user must be a string\"); write `user: \"1000\"`."
        case .execUsesServiceUser:
            "`docker compose exec` runs as the service's `user:` by default; pass `-u root` to get root."
        case .newVolumeOwnedByUser:
            "A new named volume at a path the image does not have is owned by root (`0:0`), not by the service's "
                + "`user:`: chown it in the image or an init step."
        default:
            "`user: \"uid:gid\"` replaces the image user's supplementary groups with that one group; use "
                + "`group_add` to add groups back."
        }
    }

    static func problem(_ problem: HardeningProblem) -> String {
        switch problem {
        case let .capabilitiesNotList(key, value):
            "`\(key): \(value)` is refused by Compose (\"must be a list\"); write `\(key): [\(value)]`."
        case let .unknownCapability(key, name):
            "`\(name)` in `\(key)` is not a capability the Engine knows; it refuses to create the container "
                + "(\"unknown capability\")."
        case let .securityOptMapping(item):
            "`- \(item)` is a YAML mapping, and Compose refuses it (\"must be a string\"); write it without the space: "
                + "`- \(item.replacingOccurrences(of: ": ", with: ":"))`."
        case let .misspelledNoNewPrivileges(option):
            "`\(option)` is refused by the Engine (\"invalid --security-opt\"); the option is spelled "
                + "`no-new-privileges:true`."
        case let .noNewPrivilegesServiceKey(key):
            "`\(key):` is not a service key (\"Additional property \(key) is not allowed\"); put "
                + "`no-new-privileges:true` under `security_opt:`."
        case let .unquotedUser(value):
            "`user: \(value)` is refused by Compose (\"user must be a string\"); quote it: `user: \"\(value)\"`."
        }
    }

    /// The code line a file problem rests on.
    static func line(_ problem: HardeningProblem) -> String {
        switch problem {
        case let .capabilitiesNotList(key, value): "\(key): \(value)"
        case let .unknownCapability(key, name): "\(key): \(name)"
        case let .securityOptMapping(item): "security_opt: - \(item)"
        case let .misspelledNoNewPrivileges(option): "security_opt: \(option)"
        case let .noNewPrivilegesServiceKey(key): "\(key):"
        case let .unquotedUser(value): "user: \(value)"
        }
    }
}
