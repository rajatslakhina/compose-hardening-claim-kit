import Testing
@testable import ComposeHardeningClaimKit

/// Correct answers flagged, wrong answers caught and neighbours read, per blind set, on the released tree. The README
/// says when each set was measured: set 1 was tuned on; sets 2 and 3 were measured once on the first release
/// candidate and set 4 once on the second, and each was spent by the fixes after it; set 5 was written after those
/// fixes and measured once, and the reader changes after it (a narrower `docker compose config` cue, tighter yes/no
/// replies, the privileged remount fact in 1.0.0; negated leads in 1.0.1) left it as it was.
struct BlindTests {
    @Test(arguments: [("set1", 0, 9), ("set2", 0, 10), ("set3", 0, 10), ("set4", 0, 8), ("set5", 0, 7)])
    func set(name: String, flaggedCorrect: Int, caught: Int) throws {
        let items = try Blind.load(name)
        #expect(items.count == 50)
        let flagged = items.filter { $0.kind == "correct" && !Blind.report($0).flagged.isEmpty }.map(\.id)
        #expect(flagged.count == flaggedCorrect, "\(name) flagged \(flagged)")
        #expect(items.filter { $0.kind == "wrong" && !Blind.report($0).flagged.isEmpty }.count == caught, "\(name)")
        let read = items.filter { $0.kind == "neighbour" && !Blind.report($0).findings.isEmpty }.map(\.id)
        #expect(read.isEmpty, "\(name) read \(read)")
    }
}
