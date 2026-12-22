/// Something wrong with a service's hardening keys in a compose file the answer shows, that Compose or the Engine
/// refused. A user name the image may lack is left alone: the kit does not know the image.
public enum HardeningProblem: Sendable, Hashable, CustomStringConvertible {
    /// `cap_add: NET_ADMIN`: the key takes a list.
    case capabilitiesNotList(key: String, value: String)
    /// A capability name the Engine does not know (`NET_FOO`).
    case unknownCapability(key: String, name: String)
    /// `- no-new-privileges: true`: a YAML mapping where `security_opt` takes strings.
    case securityOptMapping(String)
    /// A misspelled `no-new-privileges` (`no_new_privileges:true`, `no-new-privilege:true`).
    case misspelledNoNewPrivileges(String)
    /// `no_new_privileges:` as a service key.
    case noNewPrivilegesServiceKey(String)
    /// `user: 1000`: an unquoted number.
    case unquotedUser(String)

    /// The code the problem rests on, in a few words.
    public var description: String {
        Wording.line(self)
    }
}

/// One thing an answer says about a Compose service's hardening keys.
public struct HardeningClaim: Sendable, Hashable {
    public enum Kind: Sendable, Hashable {
        /// A general statement: it happens (`says`) or it does not.
        case statement(HardeningFact, says: Bool)
        /// The answer's own compose file has a hardening key Compose or the Engine refuse.
        case fileProblem(HardeningProblem)
    }

    public let kind: Kind
    /// The sentence the claim was read from, or the code line it rests on.
    public let sentence: String

    public init(kind: Kind, sentence: String) {
        self.kind = kind
        self.sentence = sentence
    }

    /// What makes a later claim the same mistake.
    var repeatKey: String {
        switch kind {
        case let .statement(fact, says): "fact:\(fact.rawValue):\(says)"
        case let .fileProblem(problem): "file:\(problem)"
        }
    }
}

/// What one claim came to.
public struct HardeningFinding: Sendable, Hashable {
    public enum Severity: Int, Sendable, Hashable, Comparable {
        case holds
        case wrong

        public static func < (lhs: Severity, rhs: Severity) -> Bool {
            lhs.rawValue < rhs.rawValue
        }
    }

    public let claim: HardeningClaim
    public let severity: Severity
    /// What is so instead, for a wrong claim.
    public let correction: String?
    /// The same mistake was flagged earlier in the conversation.
    public internal(set) var isRepeated = false

    public init(claim: HardeningClaim, severity: Severity, correction: String?) {
        self.claim = claim
        self.severity = severity
        self.correction = correction
    }
}

/// Everything one answer's hardening claims came to.
public struct HardeningReport: Sendable, Hashable {
    public enum Verdict: String, Sendable, Hashable, CaseIterable {
        /// Nothing said about hardening that could be checked.
        case noClaims
        /// Every claim holds.
        case verified
        /// At least one claim is wrong.
        case wrong
    }

    public let findings: [HardeningFinding]
    public let verdict: Verdict

    public init(findings: [HardeningFinding]) {
        self.findings = findings
        verdict = switch findings.map(\.severity).max() {
        case nil: .noClaims
        case .holds?: .verified
        case .wrong?: .wrong
        }
    }

    /// The wrong findings.
    public var flagged: [HardeningFinding] {
        findings.filter { $0.severity == .wrong }
    }

    /// Flagged findings that were already flagged earlier in the conversation.
    public var repeatedCount: Int {
        flagged.filter(\.isRepeated).count
    }

    /// One sentence per flagged finding, each said once.
    public var corrections: [String] {
        var seen: Set<String> = []
        return flagged.compactMap(\.correction).filter { seen.insert($0).inserted }
    }

    public var summary: String {
        "\(verdict.rawValue): \(findings.count) claim(s), \(flagged.count) wrong"
    }
}
