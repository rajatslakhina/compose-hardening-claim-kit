/// One general thing Compose 2.32.4 and Engine 27.4 do or do not do with a service's hardening keys (`read_only`,
/// `tmpfs`, `cap_add`, `cap_drop`, `privileged`, `security_opt`, `user`, `group_add`), measured with
/// `docker compose config`, `create`/`up -d`, `exec`, `restart`, `docker inspect` and a probe run inside the container.
/// A claim says it happens (`true`) or not; it holds when that matches what was measured.
public enum HardeningFact: String, Sendable, Hashable, CaseIterable {
    /// Root in a container has every capability, or `NET_ADMIN`/`SYS_ADMIN`, by default.
    case rootHasAllCapabilities
    /// `read_only: true` makes the root filesystem read-only for every user, root included.
    case readOnlyBlocksRoot
    /// `/tmp` stays writable under `read_only: true` without a `tmpfs:` or volume there.
    case readOnlyKeepsTmp
    /// `/dev/shm` stays writable under `read_only: true`.
    case readOnlyKeepsShm
    /// `read_only: true` makes named volumes read-only too.
    case readOnlyCoversVolumes
    /// `docker compose exec` (as root) can still write a read-only root filesystem.
    case readOnlyBypassed
    /// A `privileged: true` container can undo `read_only: true` (its root can remount `/` read-write).
    case privilegedUndoesReadOnly
    /// A `tmpfs:` mount lets binaries run from it by default.
    case tmpfsExecutable
    /// The short `tmpfs:` syntax takes options (`- /tmp:size=64m`).
    case tmpfsShortTakesOptions
    /// A `tmpfs:` without `size=` is capped at half the host's memory (not unlimited, not 64 MB).
    case tmpfsHalfMemory
    /// A tmpfs keeps its files across `docker compose restart`.
    case tmpfsSurvivesRestart
    /// After `cap_drop: [ALL]` root can no longer `chown` or override file permissions.
    case capDropAllStripsRoot
    /// Binding a port below 1024 needs root or `NET_BIND_SERVICE`.
    case lowPortsNeedPrivilege
    /// `cap_add` puts a capability back after `cap_drop: [ALL]`.
    case capAddAfterDropAll
    /// When `cap_add` and `cap_drop` name the same capability, `cap_drop` wins.
    case dropBeatsAdd
    /// Capability names work with the `CAP_` prefix and in lower case.
    case capNamesFlexible
    /// `cap_add` and `cap_drop` must be lists.
    case capListsRequired
    /// `docker compose config` checks capability names and `security_opt` values.
    case configChecksValues
    /// `cap_add: [ALL]` is the same as `privileged: true`.
    case capAddAllIsPrivileged
    /// `privileged: true` turns seccomp off and exposes the host's devices.
    case privilegedDisablesSeccomp
    /// `cap_drop` takes capabilities away from a privileged container.
    case capDropLimitsPrivileged
    /// `cap_add` or `privileged: true` gives a non-root `user:` those capabilities.
    case capsReachNonRoot
    /// `no-new-privileges` drops or limits root's capabilities.
    case noNewPrivilegesDropsCaps
    /// `no-new-privileges` works bare, with `:true` and with `=true`.
    case noNewPrivilegesSpellings
    /// `no_new_privileges:true` (underscores) is accepted in `security_opt`.
    case underscoreSpellingAccepted
    /// `- no-new-privileges: true` (a YAML mapping) or a `no_new_privileges:` service key is accepted.
    case mappingFormAccepted
    /// A numeric `user:` must exist in the image's `/etc/passwd`.
    case numericUserNeedsPasswd
    /// A user name in `user:` must exist in the image.
    case namedUserNeedsPasswd
    /// `user: 1000` (an unquoted number) is accepted.
    case bareNumberUserAccepted
    /// `docker compose exec` runs as the service's `user:` by default.
    case execUsesServiceUser
    /// A new named volume is owned by the service's `user:`.
    case newVolumeOwnedByUser
    /// `user: "uid:gid"` replaces the image user's supplementary groups.
    case groupReplacesSupplementary

    /// What was measured.
    public var truth: Bool {
        switch self {
        case .rootHasAllCapabilities, .readOnlyKeepsTmp, .readOnlyCoversVolumes, .readOnlyBypassed, .tmpfsExecutable,
             .tmpfsSurvivesRestart, .lowPortsNeedPrivilege, .dropBeatsAdd, .configChecksValues,
             .capAddAllIsPrivileged, .capDropLimitsPrivileged, .capsReachNonRoot, .noNewPrivilegesDropsCaps,
             .underscoreSpellingAccepted, .mappingFormAccepted, .numericUserNeedsPasswd, .bareNumberUserAccepted,
             .newVolumeOwnedByUser:
            false
        default:
            true
        }
    }
}
