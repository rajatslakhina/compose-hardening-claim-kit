/// Judges claims against what Compose 2.32.4 and Engine 27.4 did.
struct HardeningEvaluator {
    func judge(_ claim: HardeningClaim) -> HardeningFinding {
        switch claim.kind {
        case let .statement(fact, says):
            let holds = fact.truth == says
            return HardeningFinding(claim: claim, severity: holds ? .holds : .wrong,
                                    correction: holds ? nil : Wording.fact(fact))
        case let .fileProblem(problem):
            return HardeningFinding(claim: claim, severity: .wrong, correction: Wording.problem(problem))
        }
    }
}

/// Reads an answer's claims about a Compose service's hardening keys, and judges each against what was measured.
public struct HardeningClaimChecker: Sendable {
    public let reader: HardeningClaimReader

    public init() {
        reader = HardeningClaimReader()
    }

    /// What the answer and its context (the question, earlier turns) show.
    public func scene(for text: String, context: String = "") -> HardeningScene {
        SceneReader.read(answer: text, context: context, earlier: nil)
    }

    public func claims(in text: String, context: String = "") -> [HardeningClaim] {
        reader.claims(in: text, scene: scene(for: text, context: context), context: context)
    }

    public func judge(_ claim: HardeningClaim) -> HardeningFinding {
        HardeningEvaluator().judge(claim)
    }

    public func check(_ text: String, context: String = "") -> HardeningReport {
        check(text, context: context, earlier: nil).report
    }

    func check(_ text: String, context: String,
               earlier: HardeningScene?) -> (report: HardeningReport, scene: HardeningScene) {
        let scene = SceneReader.read(answer: text, context: context, earlier: earlier)
        let findings = reader.claims(in: text, scene: scene, context: context).map(HardeningEvaluator().judge)
        return (HardeningReport(findings: findings), scene)
    }
}

/// Checks the answers of one conversation in turn: a later turn that is not about hardening itself keeps only
/// a mistake flagged earlier, stated again, and that repeat is marked.
public actor HardeningLedger {
    public struct Statistics: Sendable, Hashable {
        public var reviews = 0
        public var claims = 0
        public var flagged = 0
        public var repeated = 0
    }

    public nonisolated let checker: HardeningClaimChecker
    public private(set) var statistics = Statistics()
    private var scene: HardeningScene?
    private var flaggedBefore: Set<String> = []

    public init(checker: HardeningClaimChecker = HardeningClaimChecker()) {
        self.checker = checker
    }

    public func review(_ text: String, context: String = "") -> HardeningReport {
        let (report, scene) = checker.check(text, context: context, earlier: scene)
        self.scene = scene
        let kept = scene.ownMarker ? report.findings : report.findings.filter {
            $0.severity == .wrong && flaggedBefore.contains($0.claim.repeatKey)
        }
        let findings = kept.map { finding in
            var marked = finding
            if finding.severity == .wrong, flaggedBefore.contains(finding.claim.repeatKey) { marked.isRepeated = true }
            return marked
        }
        let marked = HardeningReport(findings: findings)
        flaggedBefore.formUnion(marked.flagged.map(\.claim.repeatKey))
        statistics.reviews += 1
        statistics.claims += marked.findings.count
        statistics.flagged += marked.flagged.count
        statistics.repeated += marked.repeatedCount
        return marked
    }

    /// Starts a new conversation.
    public func forget() {
        scene = nil
        flaggedBefore = []
    }
}
