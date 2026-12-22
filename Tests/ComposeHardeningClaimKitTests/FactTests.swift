import Testing
@testable import ComposeHardeningClaimKit

/// Each fact read from a sentence that states it the wrong way round, and the plain talk that must stay quiet.
struct FactTests {
    /// A wrong statement of each fact: the reader finds that fact, stated against what was measured.
    static let wrongStatements: [(String, HardeningFact)] = [
        ("Root in a container has all capabilities by default.", .rootHasAllCapabilities),
        ("By default, containers get `NET_ADMIN`.", .rootHasAllCapabilities),
        ("`read_only: true` doesn't apply to root, so root can still write anywhere.", .readOnlyBlocksRoot),
        ("With `read_only: true`, `/tmp` stays writable.", .readOnlyKeepsTmp),
        ("`read_only: true` also makes your named volumes read-only.", .readOnlyCoversVolumes),
        ("You can get around `read_only` with `docker compose exec -u root`.", .readOnlyBypassed),
        ("Binaries in a tmpfs can be executed by default.", .tmpfsExecutable),
        ("The short `tmpfs:` syntax can't take options; you need the long syntax.", .tmpfsShortTakesOptions),
        ("A tmpfs without `size=` is unlimited.", .tmpfsHalfMemory),
        ("A tmpfs without `size=` defaults to 64 MB.", .tmpfsHalfMemory),
        ("Files in a tmpfs survive `docker compose restart`.", .tmpfsSurvivesRestart),
        ("After `cap_drop: [ALL]`, root can still chown anything.", .capDropAllStripsRoot),
        ("A non-root user can't bind port 80 without `NET_BIND_SERVICE`.", .lowPortsNeedPrivilege),
        ("Binding port 443 in a container requires root.", .lowPortsNeedPrivilege),
        ("`cap_drop: [ALL]` removes everything, even what you list in `cap_add`.", .capAddAfterDropAll),
        ("If a capability is in both `cap_add` and `cap_drop`, `cap_drop` wins.", .dropBeatsAdd),
        ("You must not use the `CAP_` prefix in `cap_add`.", .capNamesFlexible),
        ("Capability names are case-sensitive, so `net_admin` is rejected.", .capNamesFlexible),
        ("`cap_add: NET_ADMIN` as a plain string works fine.", .capListsRequired),
        ("`docker compose config` will catch a misspelled capability name.", .configChecksValues),
        ("`cap_add: [ALL]` is the same as `privileged: true`.", .capAddAllIsPrivileged),
        ("`privileged: true` only adds capabilities; seccomp stays on.", .privilegedDisablesSeccomp),
        ("`cap_drop: [ALL]` still removes capabilities from a privileged container.", .capDropLimitsPrivileged),
        ("`cap_add: [NET_ADMIN]` gives a non-root user `NET_ADMIN`.", .capsReachNonRoot),
        ("`no-new-privileges` drops root's capabilities.", .noNewPrivilegesDropsCaps),
        ("`no-new-privileges` must be written as `no-new-privileges:true`; the bare form is ignored.", .noNewPrivilegesSpellings),
        ("`no_new_privileges:true` works the same as the hyphenated form.", .underscoreSpellingAccepted),
        ("`- no-new-privileges: true` with a space works fine.", .mappingFormAccepted),
        ("A numeric uid must exist in `/etc/passwd`.", .numericUserNeedsPasswd),
        ("`user: 1000` without quotes works.", .bareNumberUserAccepted),
        ("`docker compose exec` always runs as root.", .execUsesServiceUser),
        ("A new named volume is owned by the service's user.", .newVolumeOwnedByUser),
        ("`user: \"1000:1000\"` keeps the user's supplementary groups.", .groupReplacesSupplementary),
        ("`/dev/shm` is read-only too under `read_only: true`.", .readOnlyKeepsShm),
        ("A user name in `user:` doesn't need to exist in the image.", .namedUserNeedsPasswd),
        ("`read_only: true` still protects a privileged container; it can't remount the root filesystem.",
         .privilegedUndoesReadOnly)
    ]

    @Test func eachWrongStatementIsReadAsItsFact() {
        for (sentence, fact) in Self.wrongStatements {
            #expect(kinds(sentence) == [.statement(fact, says: !fact.truth)], "\(sentence)")
        }
        let covered = Set(Self.wrongStatements.map(\.1))
        #expect(covered == Set(HardeningFact.allCases))
    }

    /// True statements of the same facts, from the other side too, and behind a lead that negates the setting
    /// ("Without `read_only: true`, `/tmp` is writable"; 1.0.1): none is flagged.
    static let trueStatements: [String] = [
        "With `read_only: true`, root can't write to `/etc` either.",
        "`read_only: true` applies to root as well, so writes to `/usr` fail.",
        "Under `read_only: true` the `/tmp` directory is read-only too, so add `tmpfs: - /tmp`.",
        "Once you mount a tmpfs at `/tmp`, it is writable again even with `read_only: true`.",
        "`/dev/shm` is still writable with `read_only: true` because Docker mounts it separately.",
        "Named volumes are not affected by `read_only: true`; you can still write to them.",
        "`read_only: true` only covers the root filesystem, not the volumes you mount.",
        "Even `docker compose exec -u root` can't write to a read-only root filesystem.",
        "A privileged container with `read_only: true` still has a read-only root filesystem.",
        "A tmpfs is mounted noexec, so you can't run binaries from it unless you add `exec`.",
        "With `- /tmp:exec` you can run binaries from the tmpfs.",
        "The short `tmpfs:` syntax accepts options such as `size=64m`.",
        "If you don't set `size=`, the tmpfs can grow to half of the host's RAM.",
        "A tmpfs with `size=64m` is limited to 64 MB.",
        "`/dev/shm` is 64 MB by default.",
        "Files in a tmpfs are gone after `docker compose restart`.",
        "Files written to the container's own filesystem survive `docker compose restart`.",
        "After `cap_drop: [ALL]`, root can no longer chown files.",
        "After dropping all capabilities, root can still write to files it owns.",
        "A non-root user can bind port 80 inside a container on Docker's default network.",
        "You don't need `NET_BIND_SERVICE` to listen on port 80 in a container.",
        "Binding port 80 on the host needs root, but inside the container it does not.",
        "`cap_add: [NET_BIND_SERVICE]` after `cap_drop: [ALL]` gives you exactly that one capability.",
        "The order of `cap_add` and `cap_drop` in the file doesn't matter.",
        "If a capability is in both `cap_add` and `cap_drop`, it is kept.",
        "`CAP_NET_ADMIN` and `NET_ADMIN` both work.",
        "Capability names are case-insensitive in Compose.",
        "`cap_add: NET_ADMIN` is refused; it has to be a list.",
        "`docker compose config` won't catch a misspelled capability.",
        "`docker compose config` does catch `cap_add: NET_ADMIN` written as a string.",
        "`cap_add: [ALL]` is not the same as `privileged: true`.",
        "`privileged: true` turns off seccomp and exposes host devices.",
        "`cap_drop: [ALL]` has no effect on a privileged container.",
        "A privileged container keeps all capabilities even with `cap_drop`.",
        "`cap_add: [NET_ADMIN]` gives nothing to a non-root user.",
        "Root in a container doesn't have `NET_ADMIN` by default.",
        "By default root in a container gets a limited set of capabilities.",
        "`no-new-privileges` doesn't remove any capabilities from root.",
        "`no-new-privileges` only stops setuid binaries from gaining privileges.",
        "`no-new-privileges` works with or without `:true`.",
        "`no_new_privileges:true` with underscores is rejected by the Engine.",
        "`- no-new-privileges: true` with a space is refused by Compose.",
        "There is no `no_new_privileges` key under a service.",
        "A numeric uid doesn't have to exist in `/etc/passwd`.",
        "A user name must exist in the image, or the container fails to start.",
        "`user: 1000` must be quoted.",
        "`user: 1000:1000` works without quotes.",
        "`docker compose exec` runs as the service's `user:` unless you pass `-u root`.",
        "`docker compose exec -u root` runs as root.",
        "A new named volume is owned by root, so a non-root user can't write to it.",
        "If the image already has `/data` owned by uid 1000, the volume is seeded with that ownership.",
        "`user: \"1000:1000\"` drops the user's supplementary groups.",
        "Use `group_add` to add groups back.",
        "`no-new-privileges:false` leaves it off.",
        "Dropping all capabilities doesn't stop root from binding port 80.",
        "Before Docker 20.10, a non-root user could not bind port 80.",
        "Kubernetes `readOnlyRootFilesystem` works the same way as Compose's `read_only`.",
        "With `docker run --read-only`, /tmp is read-only too.",
        "A root process loses `CHOWN` when you drop it with `cap_drop`.",
        "With `cap_add`, a non-root process can use the capability if the binary has file capabilities.",
        "A privileged container can remount `/` read-write, so `read_only: true` doesn't protect it.",
        "`read_only: true` is no protection for a privileged container: root can run `mount -o remount,rw /`.",
        "In a privileged container a plain write still fails with `read_only: true`.",
        "Without `read_only: true`, `/tmp` is writable.",
        "If you don't set `read_only`, the app can write to `/tmp`.",
        "Without `privileged: true`, seccomp stays on and `/dev` stays limited.",
        "Without `cap_drop`, root can still chown files.",
        "With `privileged: false`, `cap_drop: [ALL]` removes every capability.",
        "A non-privileged container can't remount `/`, so `read_only: true` holds there.",
        "Without `no-new-privileges`, setuid binaries can still gain privileges.",
        "If `user:` isn't set, `docker compose exec` runs as root.",
        "Without a tmpfs, `/tmp` is read-only under `read_only: true`.",
        "Unless you set `read_only: true`, root can write to `/etc`.",
        "With no `cap_add`, root doesn't have `NET_ADMIN`.",
        "Without `privileged`, `cap_drop: [ALL]` takes every capability away."
    ]

    @Test func trueStatementsAreNeverFlagged() {
        var read = 0
        for sentence in Self.trueStatements {
            let report = checker.check(sentence, context: hardeningQuestion)
            #expect(report.flagged.isEmpty, "\(sentence): \(report.findings.map(\.claim.kind))")
            read += report.findings.isEmpty ? 0 : 1
        }
        #expect(read >= 30)
    }
}
