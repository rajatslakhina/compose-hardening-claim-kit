import Testing
@testable import ComposeHardeningClaimKit

/// Small cases at the edges of the reader's helpers.
struct EdgeTests {
    @Test func aLongerPhraseOfTheOtherKindWins() {
        let cue = FactCue(fact: .dropBeatsAdd, subjects: ["thing"], does: ["works"], keeps: ["only works with"])
        #expect(FactReader.says(cue, Scan(Clause("the thing only works with a flag"))) == false)
        let other = FactCue(fact: .dropBeatsAdd, subjects: ["thing"], does: ["only works with"], keeps: ["works"])
        #expect(FactReader.says(other, Scan(Clause("the thing only works with a flag"))) == true)
    }

    @Test func aHitBeforeUnlessAboutTheCaseWithoutTheSubjectSaysNothing() {
        let cue = FactCue(fact: .namedUserNeedsPasswd, subjects: ["useradd"], does: ["fails"], keeps: ["works"])
        #expect(FactReader.says(cue, Scan(Clause("it fails unless you run useradd"))) == nil)
        #expect(FactReader.says(cue, Scan(Clause("useradd fails unless you are root"))) == true)
    }

    @Test func aBlankProseBlockBetweenFilesIsNoWarning() {
        let file = "```yaml\nservices:\n  api:\n    user: 1000\n```"
        let answer = "Use this:\n" + file + "\n\n" + file.replacingOccurrences(of: "user: 1000", with: "cap_add: NET_RAW")
        #expect(kinds(answer) == [.fileProblem(.unquotedUser("1000")),
                                  .fileProblem(.capabilitiesNotList(key: "cap_add", value: "NET_RAW"))])
    }

    @Test func anOpenFenceStillCounts() {
        #expect(kinds("Use:\n```yaml\nservices:\n  api:\n    user: 1000") == [.fileProblem(.unquotedUser("1000"))])
    }

    @Test func everyFactHasWording() {
        for fact in HardeningFact.allCases {
            let claim = HardeningClaim(kind: .statement(fact, says: !fact.truth), sentence: "x")
            #expect(checker.judge(claim).correction == Wording.fact(fact))
            #expect(!Wording.fact(fact).isEmpty)
        }
        #expect(Set(HardeningFact.allCases.map(Wording.fact)).count == HardeningFact.allCases.count - 1)
    }
}
