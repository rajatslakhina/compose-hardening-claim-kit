import Testing
@testable import ComposeHardeningClaimKit

/// What makes a turn about a Compose service's hardening, and what keeps a turn out.
struct SceneTests {
    @Test func aComposeTurnAboutHardening() {
        let scene = checker.scene(for: "Use `read_only: true`.", context: "How do I harden a Docker Compose service?")
        #expect(scene.aboutHardening && scene.ownMarker && !scene.pinned && !scene.foreign)
        let file = checker.scene(for: "```yaml\nservices:\n  api:\n    cap_drop: [ALL]\n```")
        #expect(file.ownMarker)
    }

    @Test func otherToolsAreLeftAlone() {
        let jetpack = "In Jetpack Compose, a read-only state holder can't write; capabilities are not dropped."
        #expect(verdict(jetpack, context: "Jetpack Compose state question") == .noClaims)
        let podman = "With podman-compose, a non-root user can't bind port 80."
        #expect(checker.scene(for: podman).pinned)
        #expect(verdict(podman) == .noClaims)
        let k8s = "In Kubernetes, set runAsNonRoot. In Compose, `cap_add: [ALL]` is the same as `privileged: true`."
        #expect(checker.scene(for: k8s).foreign)
        #expect(kinds(k8s) == [.statement(.capAddAllIsPrivileged, says: true)])
        #expect(!checker.scene(for: "The capabilities are dropped.", context: "").aboutHardening)
        #expect(checker.scene(for: "Yes.", context: "Does setcap give a binary capabilities?").foreign)
        #expect(!checker.scene(for: "No.", context: "Can systemd run my `cap_add` service?").foreign)
    }

    @Test func anEarlierTurnKeepsTheConversationOnHardening() {
        let earlier = checker.scene(for: "Use `read_only: true`.", context: "How do I harden a Docker Compose service?")
        let later = SceneReader.read(answer: "Thanks.", context: "", earlier: earlier)
        #expect(later.aboutHardening && !later.ownMarker)
    }
}
