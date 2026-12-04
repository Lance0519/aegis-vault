#include "security_bridge.h"

#include <dpapi.h>

#pragma comment(lib, "Crypt32.lib")

namespace aegis_security {

static const unsigned char kEntropy[] = "aegis-vault:win32:dpapi:v1";

bool EnableScreenCaptureProtection(HWND hwnd) {
  if (!hwnd) return false;
  return SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) != FALSE;
}

bool CopySensitiveToClipboard(HWND hwnd, const std::wstring& secret) {
  if (!OpenClipboard(hwnd)) return false;
  EmptyClipboard();

  const size_t bytes = (secret.size() + 1) * sizeof(wchar_t);
  HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
  if (!hMem) {
    CloseClipboard();
    return false;
  }
  void* dst = GlobalLock(hMem);
  memcpy(dst, secret.c_str(), bytes);
  GlobalUnlock(hMem);
  SetClipboardData(CF_UNICODETEXT, hMem);

  const UINT fmtExcludeMonitor =
      RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
  const UINT fmtHistory = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
  const UINT fmtCloud = RegisterClipboardFormatW(L"CanUploadToCloudClipboard");

  auto setZeroDwordFormat = [](UINT fmt) {
    if (fmt == 0) return;
    HGLOBAL hFlag = GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
    if (hFlag) {
      DWORD* ptr = static_cast<DWORD*>(GlobalLock(hFlag));
      *ptr = 0;
      GlobalUnlock(hFlag);
      SetClipboardData(fmt, hFlag);
    }
  };

  setZeroDwordFormat(fmtExcludeMonitor);
  setZeroDwordFormat(fmtHistory);
  setZeroDwordFormat(fmtCloud);

  CloseClipboard();
  return true;
}

void ClearClipboardNow(HWND hwnd) {
  if (OpenClipboard(hwnd)) {
    EmptyClipboard();
    CloseClipboard();
  }
}

bool ProtectVmkWithDpapi(const std::string& vmk_hex, std::vector<unsigned char>& out_blob) {
  DATA_BLOB in_data{static_cast<DWORD>(vmk_hex.size()),
                    reinterpret_cast<BYTE*>(const_cast<char*>(vmk_hex.data()))};
  DATA_BLOB entropy{sizeof(kEntropy) - 1, const_cast<BYTE*>(kEntropy)};
  DATA_BLOB out_data{};

  if (!CryptProtectData(&in_data, L"AegisVaultVMK", &entropy, nullptr, nullptr,
                        CRYPTPROTECT_UI_FORBIDDEN, &out_data)) {
    return false;
  }

  out_blob.assign(out_data.pbData, out_data.pbData + out_data.cbData);
  SecureZeroMemory(out_data.pbData, out_data.cbData);
  LocalFree(out_data.pbData);
  return true;
}

bool UnprotectVmkWithDpapi(const std::vector<unsigned char>& blob, std::string& out_vmk_hex) {
  DATA_BLOB in_data{static_cast<DWORD>(blob.size()),
                    const_cast<BYTE*>(blob.data())};
  DATA_BLOB entropy{sizeof(kEntropy) - 1, const_cast<BYTE*>(kEntropy)};
  DATA_BLOB out_data{};

  if (!CryptUnprotectData(&in_data, nullptr, &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &out_data)) {
    return false;
  }

  out_vmk_hex.assign(reinterpret_cast<char*>(out_data.pbData), out_data.cbData);
  SecureZeroMemory(out_data.pbData, out_data.cbData);
  LocalFree(out_data.pbData);
  return true;
}

}  // namespace aegis_security
