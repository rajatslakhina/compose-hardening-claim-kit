import Testing
@testable import ComposeHardeningClaimKit

/// Short replies: a plain yes or no to a yes/no question states the question, or its opposite.
struct ReplyTests {
    static let trueReplies: [(String, String)] = [
        ("Does root in a Compose container have NET_ADMIN by default?", "No."),
        ("Is `/tmp` writable under `read_only: true` without a tmpfs?", "No, it isn't."),
        ("Does `/dev/shm` stay writable with `read_only: true`?", "Yes."),
        ("Do named volumes stay writable with `read_only: true`?", "They do."),
        ("Can `docker compose exec -u root` write to a read-only root filesystem?", "No."),
        ("Is a `tmpfs:` mount noexec by default?", "Yes, it is."),
        ("Does a tmpfs survive `docker compose restart`?", "No, it's emptied."),
        ("Can a non-root user bind port 80 in a Compose service?", "Yes, on the default network."),
        ("Does `cap_add` win when the same capability is also in `cap_drop`?", "Yes."),
        ("Does `cap_drop` win when the same capability is also in `cap_add`?", "No, `cap_add` wins."),
        ("Is `cap_add: [ALL]` the same as `privileged: true`?", "No."),
        ("Does `privileged: true` turn off seccomp?", "Yes."),
        ("Does `cap_drop: [ALL]` take capabilities away from a privileged service?", "No, it has no effect."),
        ("Does `no-new-privileges` drop root's capabilities?", "No."),
        ("Is `no_new_privileges:true` accepted in `security_opt`?", "No, it's refused."),
        ("Does a numeric `user:` have to exist in the image's /etc/passwd?", "No."),
        ("Must a user name in `user:` exist in the image?", "Yes, or it fails to start."),
        ("Is `user: 1000` without quotes accepted by Compose?", "No, quote it."),
        ("Does `docker compose exec` run as the service's `user:`?", "It does."),
        ("Is a new named volume owned by the service's user?", "No, it's owned by root."),
        ("Does `user: \"1000:1000\"` drop the supplementary groups?", "Yes."),
        ("Should I use `read_only: true` or a tmpfs for `/tmp` in Compose?", "Both."),
        ("Is `privileged: true` safe for a Compose CI runner?", "It depends."),
        ("Can I combine `cap_drop` and `read_only` in Compose?", "Yes, they work together."),
        ("Does `docker compose config` validate my compose file?", "Yes, the schema."),
        ("Did the deploy job run as root in the compose stack?", "Yes, it did."),
        ("Is the CI pipeline's Compose service privileged?", "No."),
        ("Does root in a Compose container have NET_ADMIN by default, or only the basic set?", "Only the basic set."),
        ("Does `read_only: true` stop root from writing?", "Yes, root included."),
        ("Does `cap_drop: [ALL]` stop root from using chown?", "Yes."),
        ("Is `cap_add: [ALL]` the same as `privileged: true`?", "It's not."),
        ("We run it with `network_mode: host`. Does a non-root user need `NET_BIND_SERVICE` to bind port 80?", "Yes."),
        ("Does `privileged: true` turn off seccomp, and is `cap_add: [ALL]` the same as `privileged: true`?", "Yes and no."),
        ("Does `privileged: true` turn off seccomp, and is `cap_add: [ALL]` the same as `privileged: true`?", "Yes."),
        ("Is `cap_add: [ALL]` the same as `privileged: true`?", "It is different."),
        ("Does `cap_add` give a non-root Compose user a capability?", "Yes, if the binary has file capabilities."),
        ("Can a privileged Compose container get around `read_only: true`?", "Yes, it can remount the root filesystem."),
        ("If I don't set `read_only` in Compose, can root write to /etc?", "Yes."),
        ("Without `privileged: true` in Compose, does seccomp stay on?", "Yes.")
    ]

    static let wrongReplies: [(String, String)] = [
        ("Does root in a Compose container have NET_ADMIN by default?", "Yes."),
        ("Is `/tmp` writable under `read_only: true` without a tmpfs?", "Yes, it is."),
        ("Does `/dev/shm` stay writable with `read_only: true`?", "No."),
        ("Do named volumes stay writable with `read_only: true`?", "They don't."),
        ("Can `docker compose exec -u root` write to a read-only root filesystem?", "Yes."),
        ("Is a `tmpfs:` mount noexec by default?", "No."),
        ("Does a tmpfs survive `docker compose restart`?", "Yes, it does."),
        ("Does `cap_drop` win when the same capability is also in `cap_add`?", "Yes."),
        ("Is `cap_add: [ALL]` the same as `privileged: true`?", "Yes."),
        ("Does `privileged: true` turn off seccomp?", "No."),
        ("Does `cap_drop: [ALL]` take capabilities away from a privileged service?", "Yes."),
        ("Does `no-new-privileges` drop root's capabilities?", "Yes, all of them."),
        ("Is `no_new_privileges:true` accepted in `security_opt`?", "Yes."),
        ("Does a numeric `user:` have to exist in the image's /etc/passwd?", "Yes."),
        ("Must a user name in `user:` exist in the image?", "No."),
        ("Is `user: 1000` without quotes accepted by Compose?", "Yes."),
        ("Does `docker compose exec` run as the service's `user:`?", "No, always root."),
        ("Is a new named volume owned by the service's user?", "Yes."),
        ("Does `user: \"1000:1000\"` drop the supplementary groups?", "No."),
        ("Does `read_only: true` stop root from writing?", "No."),
        ("Is `cap_add: [ALL]` the same as `privileged: true`?", "It is."),
        ("Does `read_only: true` still protect a privileged Compose container from remounting?", "Yes.")
    ]

    @Test func trueRepliesAreNeverFlagged() {
        var read = 0
        for (question, answer) in Self.trueReplies {
            let report = checker.check(answer, context: question)
            #expect(report.flagged.isEmpty, "\(question) \(answer): \(report.findings.map(\.claim.kind))")
            read += report.findings.isEmpty ? 0 : 1
        }
        #expect(read >= 18)
    }

    @Test func wrongRepliesAreMostlyCaught() {
        let caught = Self.wrongReplies.filter { !checker.check($0.1, context: $0.0).flagged.isEmpty }
        #expect(caught.count >= 18)
    }

    @Test func onlyPlainYesOrNoToAPlainQuestionCounts() {
        #expect(HardeningClaimReader.polarity("No, it isn't.") == false)
        #expect(HardeningClaimReader.polarity("They do.") == true)
        #expect(HardeningClaimReader.polarity("It depends on the image.") == nil)
        #expect(HardeningClaimReader.polarity("Yes, but only when the image has the user defined already.") == nil)
        #expect(HardeningClaimReader.polarity("Maybe.") == nil)
        #expect(HardeningClaimReader.declarative("Should I use `read_only` or a tmpfs?") == nil)
        #expect(HardeningClaimReader.declarative("Is `privileged: true` safe") == nil)
        #expect(HardeningClaimReader.declarative("Why does it fail?") == nil)
        #expect(HardeningClaimReader.declarative(nil) == nil)
        #expect(HardeningClaimReader.declarative("") == nil)
        #expect(HardeningClaimReader.declarative("Before we switch to `user: \"1000:1000\"`, does it change the groups?")
            == "it change the groups")
        #expect(kinds("It doesn't.", context: "Before we switch to `user: \"1000:1000\"`, does it change the "
                      + "supplementary groups?")
            == [.statement(.groupReplacesSupplementary, says: false)])
        #expect(HardeningClaimReader.declarative("Does a tmpfs survive a restart?") == "a tmpfs survive a restart")
        #expect(kinds("No.", context: "Did root have NET_ADMIN by default in Compose before Docker 20.10?").isEmpty)
    }
}
