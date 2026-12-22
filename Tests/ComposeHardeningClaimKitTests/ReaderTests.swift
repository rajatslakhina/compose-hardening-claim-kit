import Testing
@testable import ComposeHardeningClaimKit

/// How sentences are read: replies, pronouns, conditions, quotes, instructions, history, lists and headings.
struct ReaderTests {
    @Test func aShortReplyAnswersTheQuestion() {
        #expect(kinds("Yes, `cap_drop` wins.", context: "If a capability is in both `cap_add` and `cap_drop`, does `cap_drop` win?")
            == [.statement(.dropBeatsAdd, says: true)])
        #expect(kinds("No, it isn't.", context: "Is `restart: always` ignored after a manual stop? I set `user:`.")
            .isEmpty)
        #expect(HardeningClaimReader.asksAboutHardening("Is `1000` fine for `user:`?"))
        #expect(!HardeningClaimReader.asksAboutHardening(nil))
        #expect(HardeningClaimReader.asksAboutHardening(""))
    }

    @Test func pronounsAndWhichPointBack() {
        #expect(kinds("`no-new-privileges` blocks setuid escalation. It also drops root's capabilities.")
            == [.statement(.noNewPrivilegesDropsCaps, says: true)])
        #expect(kinds("`- no-new-privileges: true` is a mapping; it is rejected by Compose.")
            == [.statement(.mappingFormAccepted, says: false)])
        #expect(kinds("You wrote `- no-new-privileges: true` as a mapping, which Compose rejects.")
            == [.statement(.mappingFormAccepted, says: false)])
    }

    @Test func conditionsTellWhatAClauseIsAbout() {
        #expect(HardeningClaimReader.splitCondition("When set, it works").1 == "When set")
        #expect(HardeningClaimReader.splitCondition("When `a,b` is set").1 == nil)
        #expect(HardeningClaimReader.splitCondition("If it is set,").1 == nil)
        #expect(kinds("With just the uid, the user's supplementary groups are kept.").isEmpty)
    }

    @Test func quotedInstructedQuestionedAndOldTextStatesNothing() {
        #expect(kinds("People say \"`cap_add: [ALL]` is the same as `privileged: true`\", but it is not.").count <= 1)
        #expect(kinds("Add `cap_add: [NET_BIND_SERVICE]` so the app can bind port 80.").isEmpty)
        #expect(kinds("To bind port 80, a non-root user needs `NET_BIND_SERVICE`.").isEmpty)
        #expect(kinds("Does a non-root user need `NET_BIND_SERVICE` to bind port 80?").isEmpty)
        #expect(kinds("Many people think a non-root user needs `NET_BIND_SERVICE` to bind port 80.").isEmpty)
        #expect(kinds("Before Docker 20.10, binding port 80 required root.").isEmpty)
        #expect(kinds("Years ago binding port 80 used to require root.").isEmpty)
        #expect(HardeningClaimReader.unquoted("an 'odd quote") == "an 'odd quote")
        #expect(HardeningClaimReader.unquoted("it's `x` and \u{201C}y\u{201D}") == "it's `x` and ")
        #expect(HardeningClaimReader.unquoted("it\u{2019}s fine") == "it\u{2019}s fine")
        #expect(HardeningClaimReader.unquoted("the users\u{2019}") == "the users\u{2019}")
    }

    @Test func flagNamesInProseAreNoNegation() {
        #expect(kinds("The no-new-privileges flag drops root's capabilities.")
            == [.statement(.noNewPrivilegesDropsCaps, says: true)])
        #expect(kinds("No new privileges keeps root's capabilities.")
            == [.statement(.noNewPrivilegesDropsCaps, says: false)])
    }

    @Test func listsHeadingsAndTablesAreReadAsTheyShouldBe() {
        let answer = """
        # `cap_add: [ALL]` is the same as `privileged: true`
        > `cap_add: [ALL]` is the same as `privileged: true`
        | `cap_add: [ALL]` | same as `privileged: true` |
        - `cap_add: [ALL]` is not the same as `privileged: true`.
        1. A tmpfs is emptied by `docker compose restart`.
        """
        #expect(kinds(answer) == [.statement(.capAddAllIsPrivileged, says: false),
                                  .statement(.tmpfsSurvivesRestart, says: false)])
        #expect(HardeningClaimReader.withoutMarker("12. item") == "item")
        #expect(HardeningClaimReader.withoutMarker("1.5 is fine") == "1.5 is fine")
    }

    @Test func aClaimMadeTwiceIsReadOnce() {
        let answer = "`docker compose exec` always runs as root. Again, `docker compose exec` always runs as root."
        #expect(checker.claims(in: answer, context: hardeningQuestion).count == 1)
    }

    @Test func agreeingPhrasesReadAsOneAndDisagreeingOnesAsNone() {
        #expect(kinds("A tmpfs is cleared by `docker compose restart`, it does not survive.")
            == [.statement(.tmpfsSurvivesRestart, says: false)])
        #expect(kinds("A tmpfs survives `docker compose restart` and is cleared.").isEmpty)
    }
}
