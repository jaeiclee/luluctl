// A single CLI executable gives Notification Center a stable bundle identity.
import AppKit
import UserNotifications

let args = Array(CommandLine.arguments.dropFirst())
func result(_ text: String, _ code: Int32 = 0) -> Never {
    print(text)
    exit(code)
}

func post(_ name: String, _ id: String, _ test: Bool, _ stopped: Bool) {
    let content = UNMutableNotificationContent()
    content.title = test ? "luluctl · Notification test" : (stopped ? "luluctl · Monitor stopped" : "LuLu · Connection blocked")
    content.body = test ? "Local alerts are enabled. No connection was blocked." :
        (stopped ? "Run luluctl doctor to check log access." : name)
    content.sound = .default
    let request = UNNotificationRequest(identifier: id, content: content, trigger: nil)
    UNUserNotificationCenter.current().add(request) { error in
        if error != nil { result("unconfirmed", 2) }
        result("submitted")
    }
}

if args == ["_review"] {
    if #available(macOS 26.0, *) {
        Task { await classify() }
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

guard let resources = Bundle.main.resourceURL,
      let python = Bundle.main.object(forInfoDictionaryKey: "CLIInterpreter") as? String else {
    result("Missing bundled runtime configuration", 2)
}
let command = [python, "-I", resources.appendingPathComponent("cli.pyz").path] + args
let argv = command.map { strdup($0) } + [nil]
execv(python, argv)
result("Check Python and rebuild luluctl", 2)
