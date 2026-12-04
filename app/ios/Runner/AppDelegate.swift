import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var securityBridge: SecurityBridge?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let bridge = SecurityBridge(window: self.window)
    bridge.register(with: engineBridge.applicationRegistrar.messenger())
    self.securityBridge = bridge
  }

  override func applicationWillResignActive(_ application: UIApplication) {
    securityBridge?.showPrivacyShield()
    super.applicationWillResignActive(application)
  }

  override func applicationDidBecomeActive(_ application: UIApplication) {
    securityBridge?.hidePrivacyShield()
    super.applicationDidBecomeActive(application)
  }
}
