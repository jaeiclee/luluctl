import FoundationModels
import Foundation

@available(macOS 26.0, *)
func classify() async {
    guard SystemLanguageModel.default.isAvailable,
          let facts = readLine(), facts.count < 300 else { result("unavailable", 1) }
    let session = LanguageModelSession(instructions: """
    Review an outbound firewall block. Reply with just one lowercase word.
    keep = keep suspected telemetry blocked.
    verify = check purpose, unfamiliar executable or conflicting rules before any change.
    narrow = manually review a narrowly scoped exception for a likely blocked app function.
    Never grant permission. Choose keep, verify or narrow.
    """)
    do {
        let reply = try await session.respond(to: facts, options: GenerationOptions(temperature: 0))
        let decision = reply.content.lowercased().trimmingCharacters(in: .punctuationCharacters.union(.whitespacesAndNewlines))
        guard ["keep", "verify", "narrow"].contains(decision) else { result("unknown", 2) }
        result(decision)
    } catch {
        result("unavailable", 1)
    }
}
