import Testing
@testable import ComposeHardeningClaimKit

/// The hardening keys of compose files an answer shows.
struct FileTests {
    static func service(_ keys: String) -> String {
        "services:\n  api:\n    image: myorg/api:2.3\n" + keys
    }

    @Test func eachMeasuredRefusalIsFound() {
        #expect(problems(Self.service("    cap_add: NET_ADMIN\n")) == [.capabilitiesNotList(key: "cap_add", value: "NET_ADMIN")])
        #expect(problems(Self.service("    cap_drop: \"ALL\"\n")) == [.capabilitiesNotList(key: "cap_drop", value: "ALL")])
        #expect(problems(Self.service("    cap_add:\n      - NET_FOO\n")) == [.unknownCapability(key: "cap_add", name: "NET_FOO")])
        #expect(problems(Self.service("    cap_add: [NET_ADMIN, \"CAP_SYS_TIMES\"]\n"))
            == [.unknownCapability(key: "cap_add", name: "CAP_SYS_TIMES")])
        #expect(problems(Self.service("    security_opt:\n      - no-new-privileges: true\n"))
            == [.securityOptMapping("no-new-privileges: true")])
        #expect(problems(Self.service("    security_opt:\n      - no_new_privileges:true\n"))
            == [.misspelledNoNewPrivileges("no_new_privileges:true")])
        #expect(problems(Self.service("    security_opt:\n      - \"no-new-privilege:true\"\n"))
            == [.misspelledNoNewPrivileges("no-new-privilege:true")])
        #expect(problems(Self.service("    no_new_privileges: true\n")) == [.noNewPrivilegesServiceKey("no_new_privileges")])
        #expect(problems(Self.service("    user: 1000\n")) == [.unquotedUser("1000")])
        #expect(problems(Self.service("    user: 1000 # the app user\n")) == [.unquotedUser("1000")])
    }

    @Test func listsOfMappingsAndDottedKeysAreWalkedPast() {
        let file = Self.service("    volumes:\n      - type: tmpfs\n        target: /tmp\n      - data:/data\n"
                                + "    labels:\n      com.example.team: core\n    command: >\n      run the app\n"
                                + "    cap_add:\n      - NET_FOO\n")
        #expect(problems(file) == [.unknownCapability(key: "cap_add", name: "NET_FOO")])
    }

    @Test func acceptedFilesHaveNoProblems() {
        for keys in ["    cap_drop: [ALL]\n    cap_add: [NET_BIND_SERVICE]\n",
                     "    cap_drop:\n    - all\n    cap_add:\n    - cap_net_admin # needed for iptables\n",
                     "    cap_add:\n      -\n      - CHOWN\n",
                     "    security_opt:\n      - no-new-privileges:true\n      - seccomp:unconfined\n",
                     "    security_opt:\n      - \"no-new-privileges: true\"\n      - no-new-privileges\n",
                     "    security_opt: [\"no-new-privileges=true\"]\n",
                     "    user: \"1000\"\n", "    user: 1000:1000\n", "    user: appuser\n", "    user:\n",
                     "    read_only: true\n    tmpfs:\n      - /tmp:size=64m\n", "    privileged: true\n    cap_drop: [ALL]\n",
                     "    cap_add: *caps\n", "    cap_add:\n"] {
            #expect(problems(Self.service(keys)).isEmpty, "\(keys)")
        }
        #expect(problems("x-caps: &caps\n  - NET_FOO\nservices:\n  api:\n    image: x\n").isEmpty)
        #expect(problems("version: \"3\"\nimage: x\n").isEmpty)
        #expect(problems("services:\n  api:\n    environment:\n      - USER=1000\n    healthcheck:\n      test: x\n").isEmpty)
    }

    @Test func problemsReadFromAnAnswerAndNotFromAWarning() {
        let file = "```yaml\n" + Self.service("    user: 1000\n") + "```"
        #expect(kinds("Use this:\n" + file) == [.fileProblem(.unquotedUser("1000"))])
        #expect(kinds("Don't write it like this:\n" + file).isEmpty)
        #expect(HardeningProblem.unquotedUser("1000").description == "user: 1000")
    }

    @Test func everyProblemHasWording() {
        let all: [HardeningProblem] = [.capabilitiesNotList(key: "cap_add", value: "X"),
                                       .unknownCapability(key: "cap_add", name: "X"), .securityOptMapping("a: b"),
                                       .misspelledNoNewPrivileges("x"), .noNewPrivilegesServiceKey("x"),
                                       .unquotedUser("1")]
        for problem in all {
            let claim = HardeningClaim(kind: .fileProblem(problem), sentence: problem.description)
            #expect(checker.judge(claim).severity == .wrong)
            #expect(checker.judge(claim).correction?.isEmpty == false)
            #expect(!Wording.line(problem).isEmpty)
        }
    }
}
