import Foundation

enum MonitorStart {
    case run, notify, stopped
}

// Count starts before exec, including a missing or broken Python runtime.
// The fourth worker is the last one. A subsequent launch only latches the
// stop and exits successfully so launchd stops requesting restarts.
func claimMonitorStart(in directory: URL) throws -> MonitorStart {
    let fm = FileManager.default
    if !fm.fileExists(atPath: directory.path) {
        try fm.createDirectory(at: directory, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
    }
    let attrs = try fm.attributesOfItem(atPath: directory.path)
    guard attrs[.type] as? FileAttributeType == .typeDirectory,
          attrs[.ownerAccountID] as? UInt32 == getuid(),
          let mode = attrs[.posixPermissions] as? Int, mode & 0o077 == 0 else {
        throw CocoaError(.fileReadNoPermission)
    }
    let file = directory.appendingPathComponent("monitor.starts")
    var starts = 0
    if fm.fileExists(atPath: file.path) {
        let previous = try fm.attributesOfItem(atPath: file.path)
        guard previous[.type] as? FileAttributeType == .typeRegular,
              previous[.ownerAccountID] as? UInt32 == getuid(),
              previous[.size] as? Int == 1,
              let count = Int(try String(contentsOf: file, encoding: .utf8)),
              (1...5).contains(count) else { throw CocoaError(.fileReadCorruptFile) }
        starts = count
    }
    if starts == 5 { return .stopped }
    try Data(String(starts+1).utf8).write(to: file, options: .atomic)
    return starts == 4 ? .notify : .run
}
