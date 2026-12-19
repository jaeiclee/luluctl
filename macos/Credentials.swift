// Local integration credentials for the signed launcher. Never accept a secret in argv.
import Foundation
import Security

private let slack = ["LULUCTL_SLACK_BOT_TOKEN", "LULUCTL_SLACK_APP_TOKEN", "LULUCTL_SLACK_OWNER"]
private let inventory = ["KOMODO_CORE_URL", "KOMODO_API_KEY", "KOMODO_API_SECRET"]
private let models = ["OPENROUTER_API_KEY", "LULUCTL_MODEL_KEY"]
private let keys = slack + inventory + models
private func query(_ name: String) -> [String:Any] {
    [kSecClass as String:kSecClassGenericPassword,
     kSecAttrService as String:"io.github.jaeiclee.luluctl",
     kSecAttrAccount as String:name]
}

func credentials(_ args: [String]) {
    guard let command = args.first else { return }
    if command == "credentials" {
        guard args.count == 3, keys.contains(args[2]), ["set","remove"].contains(args[1]) else {
            print("luluctl credentials set|remove NAME")
            print(keys.joined(separator: "\n"))
            exit(args == ["credentials","--help"] ? 0 : 2)
        }
        guard isatty(STDIN_FILENO) == 1 else { exit(2) }
        var item = query(args[2])
        var status: OSStatus
        if args[1] == "remove" {
            status = SecItemDelete(item as CFDictionary)
            if status == errSecItemNotFound { status = errSecSuccess }
        } else {
            var buffer = [CChar](repeating:0, count:8192)
            guard readpassphrase("Value (hidden) ", &buffer, buffer.count, RPP_REQUIRE_TTY) != nil else { exit(2) }
            let n = buffer.prefix(while: { $0 != 0 }).count
            guard n > 0 && n < buffer.count - 1 else { exit(2) }
            let value = Data(bytes:buffer,count:n)
            buffer.withUnsafeMutableBytes { _ = memset_s($0.baseAddress!, $0.count, 0, $0.count) }
            status = SecItemUpdate(item as CFDictionary, [kSecValueData as String:value] as CFDictionary)
            if status == errSecItemNotFound {
                item[kSecValueData as String] = value
                status = SecItemAdd(item as CFDictionary, nil)
            }
        }
        print(status == errSecSuccess ? "Keychain updated" : "Keychain unavailable")
        exit(status == errSecSuccess ? 0 : 2)
    }
    // The login job has no access to the interactive shell's exports.
    let wanted: [String]
    switch command {
    case "monitor", "setup": wanted = keys
    case "review": wanted = slack + models
    case "services": wanted = inventory
    case "model": wanted = models
    default: return
    }
    for name in wanted where getenv(name) == nil {
        var item = query(name)
        item[kSecReturnData as String] = true
        var response: CFTypeRef?
        if SecItemCopyMatching(item as CFDictionary, &response) == errSecSuccess,
           let data = response as? Data, let value = String(data:data,encoding:.utf8) {
            setenv(name,value,0)
        }
    }
}
