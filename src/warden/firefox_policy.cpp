// firefox_policy.cpp — registry verify + reg-import apply for Firefox policy.

#include "firefox_policy.h"

#include <windows.h>
#include <vector>

namespace binder::firefox {
namespace {

constexpr wchar_t kFirefoxKey[] = L"SOFTWARE\\Policies\\Mozilla\\Firefox";
constexpr wchar_t kDohKey[] = L"SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS";

bool ReadDword(HKEY root, const wchar_t* subkey, const wchar_t* valueName, DWORD& out) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return false;
    DWORD type = REG_DWORD;
    DWORD size = sizeof(DWORD);
    LSTATUS rc = RegQueryValueExW(key, valueName, nullptr, &type,
                                  reinterpret_cast<LPBYTE>(&out), &size);
    RegCloseKey(key);
    return rc == ERROR_SUCCESS && type == REG_DWORD;
}

}  // namespace

bool Verify() {
    DWORD enabled = 1;
    DWORD locked = 0;
    DWORD disablePrivate = 0;
    if (!ReadDword(HKEY_LOCAL_MACHINE, kDohKey, L"Enabled", enabled))
        return false;
    if (!ReadDword(HKEY_LOCAL_MACHINE, kDohKey, L"Locked", locked))
        return false;
    if (!ReadDword(HKEY_LOCAL_MACHINE, kFirefoxKey,
                   L"DisablePrivateBrowsing", disablePrivate))
        return false;
    return enabled == 0 && locked == 1 && disablePrivate == 1;
}

int Apply(const std::wstring& regPath) {
    std::wstring cmd = L"reg.exe import \"" + regPath + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back(L'\0');
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return static_cast<int>(GetLastError());
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return exitCode == 0 ? 0 : static_cast<int>(exitCode);
}

}  // namespace binder::firefox
