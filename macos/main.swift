// A single CLI executable gives Notification Center a stable bundle identity.
import AppKit
import UserNotifications

let args = Array(CommandLine.arguments.dropFirst())
credentials(args)
func result(_ text: String, _ code: Int32 = 0) -> Never {
    print(text)
    exit(code)
}

func post(_ name: String, _ id: String, _ test: Bool, _ stopped: Bool) {
    let content = UNMutableNotificationContent()
    content.title = test ? "luluctl · Notification test" : (stopped ? "luluctl · Monitor stopped" : "LuLu · Connection blocked")
    if name.contains("LuLu 재시작") { content.title = "luluctl · 규칙 적용 전 안내" }
    else if name.contains("DM 미확인") { content.title = "luluctl · 사용자 판단 필요" }
    else if name.hasPrefix("#") { content.title = "luluctl · 검토 및 처리 결과" }
    content.body = test ? "Local alerts are enabled. No connection was blocked." :
        name
    content.sound = .default
    let request = UNNotificationRequest(identifier: id, content: content, trigger: nil)
    UNUserNotificationCenter.current().add(request) { error in
        if stopped && args == ["monitor", "--managed"] { exit(0) }
        if error != nil { result("unconfirmed", 2) }
        result("submitted")
    }
}

if args == ["_inspect"] {
    guard let message = readLine(), message.count <= 1024 else { result("invalid", 2) }
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let alert = NSAlert()
    alert.messageText = "LuLu · 차단 규칙 확인"
    alert.informativeText = message.replacingOccurrences(of: "⏎", with: "\n")
    alert.addButton(withTitle: "확인")
    app.activate(ignoringOtherApps: true)
    alert.window.center()
    alert.window.makeKeyAndOrderFront(nil)
    print("presented")
    fflush(stdout)
    alert.runModal()
    exit(0)
}

// Resolve only a display label. Do not launch the app or return its location.
if args == ["_app_name"] {
    guard let identifier = readLine(), let executable = readLine(),
          identifier.utf8.count <= 160, executable.utf8.count <= 192,
          identifier.range(of: "^[a-zA-Z0-9_-]+([.][a-zA-Z0-9_-]+)+$", options: .regularExpression) != nil
          else { result("", 2) }
    let urls = NSWorkspace.shared.urlsForApplications(withBundleIdentifier: identifier)
    guard urls.count == 1, urls[0].isFileURL,
          let app = Bundle(url: urls[0]), app.bundleIdentifier == identifier,
          app.infoDictionary?["CFBundleExecutable"] as? String == executable
          else { result("", 2) }
    for field in ["CFBundleDisplayName", "CFBundleName"] {
        if let name = app.object(forInfoDictionaryKey: field) as? String, !name.isEmpty,
           name.count <= 48, name.rangeOfCharacter(from: .controlCharacters) == nil {
            result(name.precomposedStringWithCanonicalMapping)
        }
    }
    result("", 2)
}

if args == ["_identify"] {
    if #available(macOS 26.0, *) {
        Task { await identifyApplication() }
        dispatchMain()
    }
    result("unknown")
}

if args == ["_instruction"] {
    if #available(macOS 26.0, *) {
        Task { await classifyInstruction() }
        dispatchMain()
    } else {
        result("unclear", 1)
    }
}

if args == ["_service"] {
    if #available(macOS 26.0, *) {
        Task { await classifyService() }
        dispatchMain()
    } else {
        result("unavailable", 1)
    }
}

if args == ["_review"] || args == ["_route"] {
    if #available(macOS 26.0, *) {
        Task { await classify(routing: args == ["_route"]) }
        dispatchMain()
    } else {
        result("unavailable", 1)
    }
}

if args == ["notifications", "enable"] || args == ["notifications", "status"] || args == ["_post"] {
    let center = UNUserNotificationCenter.current()
    if args == ["notifications", "enable"] {
        center.requestAuthorization(options: [.alert, .sound]) { allowed, error in
            guard error == nil && allowed else { result("unavailable", 1) }
            post("", "test", true, false)
        }
    } else {
        center.getNotificationSettings { settings in
            guard settings.authorizationStatus == .authorized && settings.alertSetting == .enabled else {
                result("fallback", 1)
            }
            if args.last == "status" { result("authorized") }
            guard let id = readLine(), let name = readLine(),
                  id.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil,
                  name.count <= 64, !name.isEmpty else { result("invalid", 2) }
            post(name, id, false, id == String(repeating: "0", count: 32))
        }
    }
    dispatchMain()
}

if args == ["monitor", "--managed"] {
    umask(0o077)
    let state = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/luluctl")
    do {
        switch try claimMonitorStart(in: state) {
        case .run: break
        case .stopped: exit(0)
        case .notify:
            post("자동 복구 3회 후 모니터 중지 · luluctl events status 확인",
                 String(repeating: "0", count: 32), false, true)
            // Even a missing notification receipt must leave the job stopped.
            DispatchQueue.main.asyncAfter(deadline: .now() + 4) { exit(0) }
            dispatchMain()
        }
    } catch {
        // Never relaunch if the persistent restart limit cannot be enforced.
        post("복구 상태를 읽거나 저장할 수 없어 모니터 중지",
             String(repeating: "0", count: 32), false, true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 4) { exit(0) }
        dispatchMain()
    }
}

guard let resources = Bundle.main.resourceURL,
      let python = Bundle.main.object(forInfoDictionaryKey: "CLIInterpreter") as? String else {
    result("Missing bundled runtime configuration", 2)
}
let command = [python, "-I", resources.appendingPathComponent("cli.pyz").path] + args
let argv = command.map { strdup($0) } + [nil]
// Keep the signed application alive as the owner of the managed worker.
// Default posix_spawn attributes preserve launchd's process group, so bootout
// cannot leave the Python child running as a second independent monitor.
if args == ["monitor", "--managed"] || args == ["model", "request-access"] {
    var child: pid_t = 0
    let env = ProcessInfo.processInfo.environment.map { strdup($0.key + "=" + $0.value) } + [nil]
    let rc = posix_spawn(&child, python, nil, nil, argv, env)
    guard rc == 0 else { result("Worker unavailable", 2) }
    var status: Int32 = 0
    while waitpid(child, &status, 0) == -1 {
        if errno != EINTR { result("Worker status unavailable", 2) }
    }
    // Preserve unsuccessful exits for the existing bounded launchd guard.
    exit(status & 0x7f == 0 ? (status >> 8) & 0xff : 1)
}
execv(python, argv)
result("Check Python and rebuild luluctl", 2)
