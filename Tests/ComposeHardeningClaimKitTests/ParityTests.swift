import Testing
@testable import ComposeHardeningClaimKit

/// The reader's verdict on each compose file the oracle ran, against what Compose and the Engine did with it.
struct ParityTests {
    /// Refused or not depending on the image's `/etc/passwd`, which the kit cannot see: it stays silent.
    static let imageDependent: Set<String> = ["userName", "userNameCreate"]

    @Test func everyRefusalIsFoundAndNothingElse() throws {
        let cases = try Oracle.load()
        #expect(cases.count == 56)
        var refused = 0
        var judged = 0
        for (name, entry) in cases where !Self.imageDependent.contains(name) {
            guard let config = entry.config else { continue }
            judged += 1
            let failed = config.exit != 0 || (entry.create?.exit ?? 0) != 0
            if failed { refused += 1 }
            #expect(problems(entry.file).isEmpty != failed, "\(name): \(problems(entry.file))")
        }
        #expect(judged == 51)
        #expect(refused == 10)
    }

    @Test func configPassesWhatTheEngineRefusesAtCreate() throws {
        let cases = try Oracle.load()
        for name in ["capAddUnknownCreate", "nnpUnderscoreCreate", "nnpTypoCreate"] {
            #expect(cases[name]?.config?.exit == 0 && cases[name]?.create?.exit == 1, "\(name)")
        }
        #expect(cases["capAddUnknownCreate"]?.create?.error.contains("unknown capability") == true)
        #expect(cases["nnpTypoCreate"]?.create?.error.contains("invalid --security-opt") == true)
        // A user name the image lacks passes `create` and fails at start.
        #expect(cases["userNameCreate"]?.create?.exit == 0)
        #expect(cases["userName"]?.inspect?.state.Error.contains("unable to find user appuser") == true)
        for name in ["capAddString", "nnpMapping", "nnpServiceKey", "userBareInt"] {
            #expect(cases[name]?.config?.exit == 15, "\(name)")
        }
    }

    @Test func measuredValuesMatchTheFacts() throws {
        let cases = try Oracle.load()
        func probe(_ name: String) throws -> [String: String] { try #require(cases[name]?.probe) }
        // Fact 1: the default set is 14 capabilities, without NET_ADMIN.
        #expect(try Oracle.capabilityCount(probe("baseline")["CapEff"]) == 14)
        #expect(try !Oracle.has(probe("baseline")["CapEff"], bit: Oracle.netAdminBit))
        // Facts 2-5: what `read_only: true` covers.
        let readOnly = try probe("readOnly")
        #expect(readOnly["rootWrite"] == "fail" && readOnly["etcWrite"] == "fail" && readOnly["hostsWrite"] == "fail")
        #expect(readOnly["tmpWrite"] == "fail" && readOnly["shmWrite"] == "ok")
        #expect(try probe("readOnlyVolume")["dataWrite"] == "ok")
        #expect(try probe("privilegedReadOnly")["rootWrite"] == "fail")
        // Fact 5: a privileged root can remount `/` read-write; without SYS_ADMIN the remount fails.
        #expect(try probe("privilegedRemount") == ["remount": "ok", "rootWrite": "ok"])
        #expect(try probe("readOnlyRemount") == ["remount": "fail", "rootWrite": "fail"])
        // Facts 6-8: tmpfs.
        let tmpfs = try probe("readOnlyTmpfs")
        #expect(tmpfs["tmpWrite"] == "ok" && tmpfs["tmpExec"] == "fail" && tmpfs["tmpType"] == "tmpfs")
        #expect(try probe("tmpfsExecOption")["tmpExec"] == "ok")
        #expect(try probe("tmpfsSized")["tmpSizeK"] == "8192")
        // Half the memory, rounded to the kernel's pages.
        let size = try #require(tmpfs["tmpSizeK"].flatMap(Int.init))
        let memory = try #require(tmpfs["memK"].flatMap(Int.init))
        #expect(abs(size - memory / 2) <= 8)
        #expect(tmpfs["shmSizeK"] == "65536")
        // Facts 9-12: capabilities after drops and adds.
        let dropped = try probe("capDropAll")
        #expect(Oracle.capabilityCount(dropped["CapEff"]) == 0)
        #expect(dropped["chown"] == "fail" && dropped["dacOverride"] == "fail" && dropped["rootWrite"] == "ok")
        #expect(dropped["bind80"] == "ok" && dropped["portStart"] == "0")
        #expect(try Oracle.capabilityCount(probe("capDropAllAddBind")["CapEff"]) == 1)
        #expect(try Oracle.has(probe("capAddAndDropSame")["CapEff"], bit: Oracle.netAdminBit))
        // Facts 13 and 16-19: names, ALL, privileged, non-root.
        for name in ["capAddPrefix", "capAddLower"] {
            #expect(try Oracle.has(probe(name)["CapEff"], bit: Oracle.netAdminBit), "\(name)")
        }
        let all = try probe("capAddAll")
        let privileged = try probe("privileged")
        #expect(Oracle.capabilityCount(all["CapEff"]) == 41 && all["Seccomp"] == "2" && all["devCount"] == "15")
        #expect(privileged["Seccomp"] == "0" && privileged["sysMount"] == "rw")
        #expect(privileged["devCount"].flatMap(Int.init).map { $0 > 15 } == true)
        #expect(try Oracle.capabilityCount(probe("privilegedCapDrop")["CapEff"]) == 41)
        #expect(try Oracle.capabilityCount(probe("userCapAdd")["CapEff"]) == 0)
        #expect(try Oracle.capabilityCount(probe("privilegedUser")["CapEff"]) == 0)
        #expect(try probe("userNumeric")["bind80"] == "ok")
        // Facts 20, 23, 27 and 28.
        for name in ["nnpColonTrue", "nnpBare", "nnpEquals"] {
            #expect(try probe(name)["NoNewPrivs"] == "1", "\(name)")
            #expect(try Oracle.capabilityCount(probe(name)["CapEff"]) == 14, "\(name)")
        }
        #expect(try probe("nnpFalse")["NoNewPrivs"] == "0")
        #expect(try probe("userUnknownUid")["uid"] == "4321" && probe("userUnknownUid")["gid"] == "0")
        #expect(try probe("userVolume")["dataOwner"] == "0:0" && probe("userVolume")["dataWrite"] == "fail")
        #expect(try probe("userNumericGroup")["groups"] == "1000")
        #expect(try probe("userNumeric")["groups"]?.split(separator: ",").count == 10)
        #expect(try probe("groupAdd")["groups"]?.hasSuffix(",1234") == true)
    }

    @Test func lifecycleCasesMatchTheFacts() throws {
        let cases = try Oracle.load()
        let exec = try #require(cases["execUser"]?.steps)
        #expect(exec.map(\.out) == ["1000", "0", "0"])
        let restart = try #require(cases["restartTmpfs"]?.steps)
        #expect(restart.map(\.exit) == [0, 0, 2, 0])
        let readOnly = try #require(cases["execReadOnly"]?.steps)
        #expect(readOnly.map(\.exit) == [1, 1, 0])
    }
}
