import Foundation

/// Reads the hardening keys of each service in a compose file the answer shows, and returns what Compose 2.32.4 or
/// Engine 27.4 refused. A user name the image may lack is left alone: whether it exists depends on the image.
enum HardeningFileReader {
    /// The capabilities the Engine accepted on this kernel (41), without the `CAP_` prefix.
    static let capabilities: Set<String> = [
        "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP",
        "LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER",
        "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE",
        "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP",
        "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF",
        "CHECKPOINT_RESTORE"
    ]

    static func problems(_ block: AnswerBlock) -> [HardeningProblem] {
        parse(block).flatMap(problems(in:))
    }

    static func problems(in service: Service) -> [HardeningProblem] {
        var found: [HardeningProblem] = []
        for key in ["cap_add", "cap_drop"] {
            if let value = service.keys[key], !value.isEmpty, !value.hasPrefix("["), !value.hasPrefix("*") {
                found.append(.capabilitiesNotList(key: key, value: unquoted(value)))
            }
        }
        // Measured: the Engine refused an unknown name in `cap_add`; `cap_drop` was not measured with one.
        for name in service.items["cap_add", default: []].map(unquoted) where !known(name) {
            found.append(.unknownCapability(key: "cap_add", name: name))
        }
        for item in service.items["security_opt", default: []] {
            if !isQuoted(item), let (key, value) = pair(item), !value.isEmpty {
                found.append(.securityOptMapping(key + ": " + value))
                continue
            }
            let option = unquoted(item)
            let name = option.prefix { $0 != ":" && $0 != "=" }.lowercased()
            if name != "no-new-privileges", name.contains("new"), name.contains("privilege") {
                found.append(.misspelledNoNewPrivileges(option))
            }
        }
        for key in ["no_new_privileges", "no-new-privileges"] where service.keys[key] != nil {
            found.append(.noNewPrivilegesServiceKey(key))
        }
        if let user = service.keys["user"], !user.isEmpty, user.allSatisfy(\.isNumber) {
            found.append(.unquotedUser(user))
        }
        return found
    }

    /// `NET_ADMIN`, `CAP_NET_ADMIN`, `net_admin` and `ALL` are names the Engine accepted.
    static func known(_ name: String) -> Bool {
        var upper = name.uppercased()
        if upper.hasPrefix("CAP_") { upper = String(upper.dropFirst(4)) }
        return upper == "ALL" || capabilities.contains(upper)
    }

    static func isQuoted(_ value: String) -> Bool {
        guard value.count >= 2, let first = value.first, first == "\"" || first == "'" else { return false }
        return value.last == first
    }

    static func unquoted(_ value: String) -> String {
        isQuoted(value) ? String(value.dropFirst().dropLast()) : value
    }

    /// A service's keys (directly under the service) with their raw values, and the items of its lists.
    struct Service {
        var keys: [String: String] = [:]
        var items: [String: [String]] = [:]
    }

    /// Each service under a top-level `services:`.
    static func parse(_ block: AnswerBlock) -> [Service] {
        guard block.lines.contains(where: { $0.hasPrefix("services:") }) else { return [] }
        var parser = Parser()
        for line in block.lines { parser.read(line) }
        return parser.order.compactMap { parser.services[$0] }
    }

    /// Reads a compose file line by line, keeping the path of keys above each line.
    struct Parser {
        var services: [String: Service] = [:]
        var order: [String] = []
        var stack: [(indent: Int, key: String)] = []

        mutating func read(_ line: String) {
            let text = line.trimmed
            guard !text.isEmpty, !text.hasPrefix("#") else { return }
            let indent = line.prefix { $0 == " " }.count
            if text.hasPrefix("- ") || text == "-" {
                item(String(text.dropFirst()).trimmed, indent: indent)
                return
            }
            guard let (key, value) = HardeningFileReader.pair(text) else { return }
            while let last = stack.last, last.indent >= indent { stack.removeLast() }
            stack.append((indent, key))
            let path = stack.map(\.key)
            guard path.count >= 2, path[0] == "services" else { return }
            let name = path[1]
            if services[name] == nil {
                services[name] = Service()
                order.append(name)
            }
            guard path.count == 3 else { return }
            services[name]?.keys[key] = value
            if value.hasPrefix("["), value.hasSuffix("]") {
                services[name]?.items[key] = value.dropFirst().dropLast().split(separator: ",").map { $0.trimmed }
                    .filter { !$0.isEmpty }
            }
        }

        /// `- NET_ADMIN` under `cap_add:` (indented, or at the key's own indent).
        mutating func item(_ value: String, indent: Int) {
            while let last = stack.last, last.indent > indent { stack.removeLast() }
            let path = stack.map(\.key)
            guard path.count == 3, path[0] == "services", !value.isEmpty else { return }
            var cleaned = value
            if let hash = cleaned.range(of: " #") { cleaned = cleaned[..<hash.lowerBound].trimmed }
            services[path[1]]?.items[path[2], default: []].append(cleaned)
        }
    }

    /// `key: value` (the value may be empty); `nil` for a line without a plain key.
    static func pair(_ text: String) -> (String, String)? {
        guard let colon = text.firstIndex(of: ":") else { return nil }
        let key = String(text[..<colon])
        let after = text[text.index(after: colon)...]
        guard !key.isEmpty, key.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" || $0 == "-" || $0 == "." }),
              after.isEmpty || after.hasPrefix(" ") else { return nil }
        var value = after.trimmed
        if let hash = value.range(of: " #") { value = value[..<hash.lowerBound].trimmed }
        return (key, value)
    }
}
