#include "flutter_window.h"

#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>

#include <optional>
#include <string>

#include "flutter/generated_plugin_registrant.h"
#include "security_bridge.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  // Enforce anti-screenshot / anti-screen-recording protection immediately.
  aegis_security::EnableScreenCaptureProtection(GetHandle());

  security_channel_ =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          flutter_controller_->engine()->messenger(), "com.aegisvault/security",
          &flutter::StandardMethodCodec::GetInstance());

  HWND hwnd = GetHandle();
  security_channel_->SetMethodCallHandler(
      [hwnd](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
        const auto& method = call.method_name();
        if (method == "enableScreenCaptureProtection") {
          result->Success(flutter::EncodableValue(
              aegis_security::EnableScreenCaptureProtection(hwnd)));
        } else if (method == "clearClipboard") {
          aegis_security::ClearClipboardNow(hwnd);
          result->Success(flutter::EncodableValue(true));
        } else if (method == "copySensitive") {
          if (const auto* args =
                  std::get_if<flutter::EncodableMap>(call.arguments())) {
            auto it = args->find(flutter::EncodableValue("text"));
            if (it != args->end()) {
              if (const auto* utf8 = std::get_if<std::string>(&it->second)) {
                int len = MultiByteToWideChar(CP_UTF8, 0, utf8->c_str(), -1, nullptr, 0);
                std::wstring wide(len > 0 ? len - 1 : 0, L'\0');
                if (len > 1) {
                  MultiByteToWideChar(CP_UTF8, 0, utf8->c_str(), -1, wide.data(), len);
                }
                bool ok = aegis_security::CopySensitiveToClipboard(hwnd, wide);
                if (!wide.empty()) {
                  SecureZeroMemory(wide.data(), wide.size() * sizeof(wchar_t));
                }
                result->Success(flutter::EncodableValue(ok));
                return;
              }
            }
          }
          result->Success(flutter::EncodableValue(false));
        } else if (method == "isBiometricHardwareAvailable") {
          // Windows Hello WinRT consent bridge can be enabled when building with WinRT SDK.
          result->Success(flutter::EncodableValue(false));
        } else {
          result->NotImplemented();
        }
      });

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  security_channel_.reset();
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
