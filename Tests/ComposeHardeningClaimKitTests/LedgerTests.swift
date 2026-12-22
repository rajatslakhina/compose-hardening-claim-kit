import Testing
@testable import ComposeHardeningClaimKit

/// A conversation checked turn by turn.
struct LedgerTests {
    let mistake = "`no-new-privileges` drops root's capabilities."

    @Test func aRepeatedMistakeIsMarked() async {
        let ledger = HardeningLedger()
        let first = await ledger.review(mistake, context: hardeningQuestion)
        #expect(first.flagged.count == 1 && first.repeatedCount == 0)
        let second = await ledger.review("Again, " + mistake, context: "Anything else?")
        #expect(second.flagged.count == 1 && second.repeatedCount == 1)
        #expect(second.flagged.first?.isRepeated == true)
        // A later turn not about hardening keeps only a repeated mistake.
        let aside = await ledger.review("Also, `no-new-privileges` drops root's capabilities, and the build is green.",
                                        context: "Thanks!")
        #expect(aside.findings.count == 1)
        let stats = await ledger.statistics
        #expect(stats == HardeningLedger.Statistics(reviews: 3, claims: 3, flagged: 3, repeated: 2))
    }

    @Test func aTurnWithoutItsOwnMarkerKeepsOnlyRepeats() async {
        let ledger = HardeningLedger()
        let mistake = "Binding ports below 1024 needs root."
        _ = await ledger.review(mistake, context: hardeningQuestion)
        let aside = await ledger.review("Again, " + mistake.lowercased(), context: "Thanks!")
        #expect(aside.findings.count == 1 && aside.repeatedCount == 1)
        let file = "Use:\n```yaml\nservices:\n  api:\n    user: 1000\n```"
        _ = await ledger.review(file, context: hardeningQuestion)
        let again = await ledger.review(file, context: hardeningQuestion)
        #expect(again.repeatedCount == 1)
    }

    @Test func forgetStartsOver() async {
        let ledger = HardeningLedger(checker: HardeningClaimChecker())
        _ = await ledger.review(mistake, context: hardeningQuestion)
        await ledger.forget()
        let again = await ledger.review(mistake, context: hardeningQuestion)
        #expect(again.repeatedCount == 0)
        let quiet = await ledger.review("Thanks.", context: "")
        #expect(quiet.verdict == .noClaims)
    }

    @Test func reportsSayWhatTheyHold() {
        let verified = checker.check("A tmpfs is emptied by `docker compose restart`.", context: hardeningQuestion)
        #expect(verified.verdict == .verified && verified.flagged.isEmpty && verified.corrections.isEmpty)
        #expect(verified.summary == "verified: 1 claim(s), 0 wrong")
        #expect(HardeningReport(findings: []).verdict == .noClaims)
        #expect(HardeningFinding.Severity.holds < .wrong)
        let claim = HardeningClaim(kind: .statement(.execUsesServiceUser, says: true), sentence: "x")
        #expect(checker.judge(claim).severity == .holds)
        #expect(HardeningClaimReader().claims(in: "x", scene: HardeningScene()).isEmpty)
    }
}
