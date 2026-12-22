import Testing
@testable import ComposeHardeningClaimKit

/// Sentences about neighbouring tools and about other uses of the same words: each must read nothing.
struct AdjacentTests {
    static let quiet = [
        "In Kubernetes, `readOnlyRootFilesystem: true` makes the root filesystem read-only for every user.",
        "Set `runAsNonRoot: true` in the pod's securityContext so the kubelet refuses root.",
        "The Dockerfile's `USER app` line sets the default user, so create the user first with useradd.",
        "With `docker run --cap-drop ALL`, root can still chown files it owns.",
        "`docker run --read-only` keeps `/tmp` writable if you add `--tmpfs /tmp`.",
        "systemd's CapabilityBoundingSet limits what a service can do on the host.",
        "Use `setcap cap_net_bind_service=+ep` on the binary so a host user can bind port 80.",
        "On the host, binding port 80 needs root unless you change ip_unprivileged_port_start.",
        "Rootless Docker can't bind ports below 1024 without changing the sysctl.",
        "Publishing `80:80` in `ports:` binds port 80 on the host.",
        "In a Swarm stack, `cap_add` was ignored by older releases.",
        "The `restart: always` policy restarts the container after a reboot.",
        "`docker compose down -v` removes the named volumes too.",
        "The volume is seeded from the image when `/data` already exists there with uid 1000 as owner.",
        "A bind mount from the host keeps the host directory's ownership.",
        "Our CI pipeline runs as a non-root user and caches the build.",
        "The app user in the image has uid 1000.",
        "`docker compose config` prints the merged file.",
        "The `tmpfs` type in the long volume syntax takes a `tmpfs: size:` option.",
        "Podman runs containers without root by default.",
        "AppArmor profiles depend on the host kernel.",
        "In that case, the image's capabilities file is read by the app.",
        "Privileged ports on a router are configured in its admin page.",
        "The Jetpack Compose `remember` state survives recomposition but not a restart of the activity."
    ]

    @Test func neighboursReadNothing() {
        for sentence in Self.quiet {
            #expect(kinds(sentence).isEmpty, "\(sentence): \(kinds(sentence))")
        }
    }

    @Test func historyAndTwoTopicRepliesStayQuiet() {
        #expect(kinds("Before Docker 20.10 a non-root user couldn't bind port 80; now it can.").count <= 1)
        #expect(verdict("Both.", context: "Should I use `read_only: true` or a tmpfs for `/tmp`?") == .noClaims)
        #expect(verdict("It depends.", context: "Is `privileged: true` safe in CI?") == .noClaims)
    }
}
