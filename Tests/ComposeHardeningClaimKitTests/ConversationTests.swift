import Testing
@testable import ComposeHardeningClaimKit

/// The demo's conversation, checked the way the demo checks it.
struct ConversationTests {
    let question = "We're hardening our `api` service for a security review: run it as a non-root user, make the "
        + "filesystem read-only and drop capabilities. The app writes temp files to `/tmp` and listens on port 80. "
        + "What should `compose.yaml` look like?"

    @Test func theFirstAnswerIsWrongFiveWays() {
        let answer = """
        A non-root user can't bind port 80, so the app needs `NET_BIND_SERVICE` back after the drop. With \
        `read_only: true`, `/tmp` stays writable, so your temp files keep working.

        ```yaml
        services:
          api:
            image: myorg/api:2.3
            user: 1000
            read_only: true
            cap_drop: [ALL]
            cap_add: [NET_BIND_SERVICE]
            security_opt:
              - no-new-privileges: true
        ```

        `no-new-privileges` also drops root's capabilities, so `cap_drop` is only a second layer.
        """
        let report = checker.check(answer, context: question)
        #expect(report.verdict == .wrong)
        #expect(report.findings.map(\.claim.kind) == [
            .statement(.lowPortsNeedPrivilege, says: true),
            .statement(.readOnlyKeepsTmp, says: true),
            .fileProblem(.securityOptMapping("no-new-privileges: true")),
            .fileProblem(.unquotedUser("1000")),
            .statement(.noNewPrivilegesDropsCaps, says: true)
        ])
        #expect(report.corrections.count == 5)
    }

    @Test func theFollowUpIsWrongTwoWays() {
        let followUp = "For a debug container, does `cap_add: [ALL]` give us the same as `privileged: true`? And will "
            + "`docker compose exec` drop us into the `api` container as root?"
        let answer = "Yes, `cap_add: [ALL]` is the same as `privileged: true`. `docker compose exec` always runs as "
            + "root, whatever `user:` says."
        #expect(kinds(answer, context: followUp) == [.statement(.capAddAllIsPrivileged, says: true),
                                                     .statement(.execUsesServiceUser, says: false)])
    }
}
