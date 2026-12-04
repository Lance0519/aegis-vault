#ifndef AEGIS_SECURITY_BRIDGE_H_
#define AEGIS_SECURITY_BRIDGE_H_

#include <windows.h>
#include <string>
#include <vector>

namespace aegis_security {

bool EnableScreenCaptureProtection(HWND hwnd);
bool CopySensitiveToClipboard(HWND hwnd, const std::wstring& secret);
void ClearClipboardNow(HWND hwnd);
bool ProtectVmkWithDpapi(const std::string& vmk_hex, std::vector<unsigned char>& out_blob);
bool UnprotectVmkWithDpapi(const std::vector<unsigned char>& blob, std::string& out_vmk_hex);

}  // namespace aegis_security

#endif  // AEGIS_SECURITY_BRIDGE_H_
