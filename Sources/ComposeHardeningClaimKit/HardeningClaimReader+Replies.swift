extension HardeningClaimReader {
    static let affirmations = ["yes", "yep", "yeah", "correct", "right", "true", "exactly", "absolutely", "it does",
                               "they do", "it is", "they are", "it will", "they will", "it can", "they can", "it has",
                               "they have", "it's", "they're", "there is", "there are"]
    /// Checked first: "it is not" starts like "it is".
    static let denials = ["no", "nope", "false", "it doesn't", "it does not", "they don't", "they do not", "it isn't",
                          "it is not", "they aren't", "they are not", "it won't", "it will not", "it can't",
                          "it cannot", "they can't", "they won't", "it hasn't", "they haven't", "not at all", "never",
                          "not really", "there isn't", "there is not", "there's no", "there aren't", "it will not"]
    /// A reply with any of these is not a plain yes or no.
    static let hedges = ["depends", "not necessarily", "not always", "both", "either", "only if", "unless", "partly",
                         "sort of", "mostly", "usually", "sometimes"]
    static let auxiliaries: Set<String> = ["do", "does", "did", "is", "are", "can", "will", "would", "has", "have",
                                           "was", "were"]

    /// "They do." "No, it isn't.": a short reply that is a plain yes (`true`) or no (`false`).
    static func polarity(_ clause: String) -> Bool? {
        let text = clause.folded.trimmed
        guard text.split(separator: " ").count <= 7, !Words.containsAny(text, hedges) else { return nil }
        func opens(_ phrases: [String]) -> Bool {
            phrases.contains { phrase in
                text == phrase || [",", " ", ".", ":", ";", "!"].contains { text.hasPrefix(phrase + $0) }
            }
        }
        if opens(denials) { return false }
        return opens(affirmations) ? true : nil
    }

    /// The question's last sentence as a statement, when it is a plain yes/no question: "Do tmpfs contents survive
    /// `docker compose restart`?" states "tmpfs contents survive `docker compose restart`". A question with "or", or
    /// one that opens on a negation, is not.
    static func declarative(_ question: String?) -> String? {
        guard let question else { return nil }
        var ask = (Sentences.split(question.components(separatedBy: "\n")).last ?? question).trimmed
        // "Before we switch, does it change ...?": the question starts after the leading clause.
        if let start = auxiliaries.compactMap({ ask.range(of: ", " + $0 + " ", options: .caseInsensitive)?.lowerBound })
            .min() {
            ask = String(ask[ask.index(start, offsetBy: 2)...])
        }
        var words = ask.split(separator: " ").map(String.init)
        guard ask.hasSuffix("?"), let first = words.first?.folded, auxiliaries.contains(first),
              !Words.contains(Sentences.prose(ask), "or") else { return nil }
        if ["do", "does", "did"].contains(first) { words.removeFirst() }
        return normalized(unquoted(wrapped(String(words.joined(separator: " ").dropLast()))))
    }

    /// What a plain yes or no to the question states, when the reply states nothing itself.
    static func answered(_ clause: String, question: String?) -> [FactReader.Statement] {
        guard let yes = polarity(clause), let ask = declarative(question),
              !Words.containsAny(Sentences.plain(ask), history) else { return [] }
        return FactReader.statements(Scan(Clause(ask)), condition: question, sentence: ask)
            .map { FactReader.Statement(fact: $0.fact, says: $0.says == yes) }
    }
}
