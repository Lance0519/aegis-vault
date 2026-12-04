import Flutter
import LocalAuthentication
import Security
import UIKit

final class SecurityBridge {
    static let channelName = "com.aegisvault/security"
    private static let service = "com.aegisvault.biometric.vmk"
    private static let account = "vault_master_key_v1"

    private weak var window: UIWindow?
    private var privacyBlurView: UIVisualEffectView?

    init(window: UIWindow?) {
        self.window = window
    }

    func register(with messenger: FlutterBinaryMessenger) {
        let channel = FlutterMethodChannel(name: Self.channelName, binaryMessenger: messenger)
        channel.setMethodCallHandler { [weak self] call, result in
            self?.handle(call: call, result: result)
        }
    }

    func showPrivacyShield() {
        guard let win = window, privacyBlurView == nil else { return }
        let blur = UIVisualEffectView(effect: UIBlurEffect(style: .systemChromeMaterialDark))
        blur.frame = win.bounds
        blur.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        win.addSubview(blur)
        privacyBlurView = blur
    }

    func hidePrivacyShield() {
        privacyBlurView?.removeFromSuperview()
        privacyBlurView = nil
    }

    private func handle(call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "enableScreenCaptureProtection":
            result(true)
        case "isBiometricHardwareAvailable":
            let ctx = LAContext()
            var error: NSError?
            result(ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error))
        case "wrapVmkWithBiometrics":
            guard let args = call.arguments as? [String: Any],
                  let vmkHex = args["vmkHex"] as? String else {
                result(FlutterError(code: "INVALID_ARGS", message: "vmkHex required", details: nil))
                return
            }
            result(storeVmkInBiometricKeychain(vmkHex: vmkHex))
        case "authenticateAndUnwrapVmk":
            let args = call.arguments as? [String: Any]
            let reason = (args?["reason"] as? String) ?? "Unlock Aegis Vault"
            DispatchQueue.global(qos: .userInitiated).async {
                let vmkHex = self.readVmkFromBiometricKeychain(reason: reason)
                DispatchQueue.main.async { result(vmkHex) }
            }
        case "clearBiometricWrap":
            deleteKeychainItem()
            result(true)
        case "copySensitive":
            let args = call.arguments as? [String: Any]
            let text = (args?["text"] as? String) ?? ""
            let expireSeconds = (args?["expireSeconds"] as? Int) ?? 25
            let expiration = Date().addingTimeInterval(TimeInterval(expireSeconds))
            UIPasteboard.general.setItems(
                [[UIPasteboard.typeAutomatic: text]],
                options: [.localOnly: true, .expirationDate: expiration]
            )
            result(true)
        case "clearClipboard":
            UIPasteboard.general.items = []
            result(true)
        default:
            result(FlutterMethodNotImplemented)
        }
    }

    private func storeVmkInBiometricKeychain(vmkHex: String) -> Bool {
        deleteKeychainItem()
        guard let data = vmkHex.data(using: .utf8) else { return false }
        var accessError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            &accessError
        ) else {
            return false
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecAttrAccessControl as String: accessControl,
            kSecValueData as String: data
        ]
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }

    private func readVmkFromBiometricKeychain(reason: String) -> String? {
        let context = LAContext()
        context.localizedReason = reason
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func deleteKeychainItem() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account
        ]
        SecItemDelete(query as CFDictionary)
    }
}
