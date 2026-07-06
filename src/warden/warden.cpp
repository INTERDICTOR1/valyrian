// warden.cpp — unit W01: Windows service scaffold for the binder warden.
//
// Runs as LocalSystem, auto-start, restart-on-failure (failure actions set by the
// install script). The service loop periodically re-asserts the WFP filters (W02),
// browser policy (W03), AppLocker (W04) and hosts sinkhole (W05) -- but ONLY when
// effective mode == "enforce". Effective mode follows the contract proven in
// warden_config.py: it stays "observe" (dry-run: log intended heals, change
// nothing) until the H90 seal marker exists AND warden.json opts into enforce.
//
// Build (handed-off gate, MSVC + Windows SDK):
//   cl /EHsc /std:c++17 /DUNICODE /D_UNICODE warden.cpp firefox_policy.cpp ^
//      ..\wfp\wfp_filters.cpp /Fe:binder_warden.exe fwpuclnt.lib ole32.lib ^
//      rpcrt4.lib advapi32.lib
//
// ARTIFACT ONLY. The build agent does not compile/install/run this. The seal-
// gating logic it depends on is unit-tested by test_warden_config.py.

#include <windows.h>
#include <string>
#include <fstream>
#include <ctime>

#include "../wfp/wfp_filters.h"
#include "firefox_policy.h"

namespace {

constexpr wchar_t kServiceName[] = L"binderwarden";

SERVICE_STATUS        g_status{};
SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
HANDLE                g_stopEvent = nullptr;

// --- minimal config read (mirrors warden_config.py contract) ---------------
struct Config {
    std::wstring specPath = L"C:\\ProgramData\\binder\\wfp_spec.txt";
    std::wstring logPath  = L"C:\\ProgramData\\binder\\warden.log";
    std::wstring sealMarker = L"C:\\ProgramData\\binder\\SEALED";
    std::wstring firefoxPolicyReg = L"C:\\ProgramData\\binder\\firefox_policy.reg";
    std::wstring mode = L"observe";
    std::wstring pythonExe = L"C:\\ProgramData\\binder\\python\\python.exe";
    std::wstring w07Script = L"C:\\ProgramData\\binder\\scripts\\warden_w07_tick.py";
    std::wstring wardenJson = L"C:\\ProgramData\\binder\\warden.json";
    DWORD intervalSeconds = 15;
};

// Tiny value extractor for the few flat keys we need (avoids a JSON dep). The
// authoritative parse/validation is warden_config.py; here we only need to read
// what a correctly-written warden.json contains.
std::wstring JsonStr(const std::string& json, const std::string& key) {
    auto k = "\"" + key + "\"";
    auto p = json.find(k);
    if (p == std::string::npos) return L"";
    p = json.find(':', p);
    auto q1 = json.find('"', p + 1);
    auto q2 = json.find('"', q1 + 1);
    if (q1 == std::string::npos || q2 == std::string::npos) return L"";
    std::string v = json.substr(q1 + 1, q2 - q1 - 1);
    std::string out;  // unescape doubled backslash to single
    for (size_t i = 0; i < v.size(); ++i) {
        if (v[i] == '\\' && i + 1 < v.size() && v[i + 1] == '\\') { out += '\\'; ++i; }
        else out += v[i];
    }
    return std::wstring(out.begin(), out.end());
}

Config LoadConfig(const std::wstring& path) {
    Config c;
    std::ifstream f(path);
    if (!f) return c;
    std::string json((std::istreambuf_iterator<char>(f)),
                     std::istreambuf_iterator<char>());
    if (auto v = JsonStr(json, "spec_path");  !v.empty()) c.specPath = v;
    if (auto v = JsonStr(json, "log_path");   !v.empty()) c.logPath = v;
    if (auto v = JsonStr(json, "seal_marker");!v.empty()) c.sealMarker = v;
    if (auto v = JsonStr(json, "firefox_policy_reg"); !v.empty())
        c.firefoxPolicyReg = v;
    if (auto v = JsonStr(json, "mode");       !v.empty()) c.mode = v;
    if (auto v = JsonStr(json, "python_exe"); !v.empty()) c.pythonExe = v;
    if (auto v = JsonStr(json, "warden_w07_script"); !v.empty()) c.w07Script = v;
    if (auto v = JsonStr(json, "data_dir"); !v.empty())
        c.wardenJson = v + L"\\warden.json";
    return c;
}

bool SealPresent(const Config& c) {
    return GetFileAttributesW(c.sealMarker.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// The same contract as warden_config.effective_mode().
bool ShouldEnforce(const Config& c) {
    return c.mode == L"enforce" && SealPresent(c);
}

void Log(const Config& c, const std::wstring& msg) {
    std::wofstream f(c.logPath, std::ios::app);
    if (!f) return;
    std::time_t t = std::time(nullptr);
    wchar_t ts[32];
    wcsftime(ts, 32, L"%Y-%m-%dT%H:%M:%SZ", std::gmtime(&t));
    f << ts << L" " << msg << L"\n";
}

void SetState(DWORD state, DWORD wait = 0) {
    g_status.dwCurrentState = state;
    g_status.dwControlsAccepted =
        (state == SERVICE_START_PENDING) ? 0 : SERVICE_ACCEPT_STOP;
    g_status.dwWaitHint = wait;
    SetServiceStatus(g_statusHandle, &g_status);
}

// Mutual-respawn half: if the guardian service is down, restart it. The guardian
// does the same for the warden (guardian.cpp). watchdog_action contract.
void RespawnPeerIfDown(const wchar_t* peer) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, peer, SERVICE_QUERY_STATUS | SERVICE_START);
    if (svc) {
        SERVICE_STATUS st{};
        // Respawn on any non-running peer (matches guardian.cpp and
        // heal_logic.watchdog_action), not just the terminal STOPPED state.
        if (QueryServiceStatus(svc, &st) &&
            st.dwCurrentState != SERVICE_RUNNING &&
            st.dwCurrentState != SERVICE_START_PENDING)
            StartServiceW(svc, 0, nullptr);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

void RunW07Tick(const Config& c, bool enforce) {
    if (GetFileAttributesW(c.pythonExe.c_str()) == INVALID_FILE_ATTRIBUTES ||
        GetFileAttributesW(c.w07Script.c_str()) == INVALID_FILE_ATTRIBUTES)
        return;
    std::wstring cmd = L"\"" + c.pythonExe + L"\" \"" + c.w07Script +
        L"\" --warden-json \"" + c.wardenJson + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> mutable(cmd.begin(), cmd.end());
    mutable.push_back(L'\0');
    if (CreateProcessW(nullptr, mutable.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 120000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else if (enforce) {
        Log(c, L"[enforce] W07 tick failed to start (rc="
                + std::to_wstring(GetLastError()) + L")");
    }
}

void HealOnce(const Config& c) {
    RespawnPeerIfDown(L"binderguardian");
    bool enforce = ShouldEnforce(c);
    RunW07Tick(c, enforce);
    bool wfpOk = binder::wfp::Verify(c.specPath);
    if (!wfpOk) {
        if (enforce) {
            int rc = binder::wfp::Apply(c.specPath);
            Log(c, L"[enforce] WFP drift -> re-applied rc=" + std::to_wstring(rc));
        } else {
            Log(c, L"[observe] WFP drift detected (would re-apply; dry-run)");
        }
    } else {
        Log(c, enforce ? L"[enforce] WFP intact" : L"[observe] WFP intact");
    }
    bool firefoxOk = binder::firefox::Verify();
    if (!firefoxOk) {
        if (enforce) {
            int rc = binder::firefox::Apply(c.firefoxPolicyReg);
            Log(c, L"[enforce] Firefox policy drift -> reg import rc="
                    + std::to_wstring(rc));
        } else {
            Log(c, L"[observe] Firefox policy drift detected "
                    L"(would reg import; dry-run)");
        }
    } else {
        Log(c, enforce ? L"[enforce] Firefox policy intact"
                       : L"[observe] Firefox policy intact");
    }
    // W03 Chrome/Edge, W04 AppLocker, W05 hosts re-assert hooks live here in
    // the full build; in observe they only log intended actions.
}

void WINAPI CtrlHandler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        SetState(SERVICE_STOP_PENDING, 3000);
        SetEvent(g_stopEvent);
    }
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_statusHandle = RegisterServiceCtrlHandlerW(kServiceName, CtrlHandler);
    if (!g_statusHandle) return;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    SetState(SERVICE_START_PENDING, 3000);

    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Config c = LoadConfig(L"C:\\ProgramData\\binder\\warden.json");
    SetState(SERVICE_RUNNING);
    Log(c, ShouldEnforce(c) ? L"warden started (ENFORCE)"
                            : L"warden started (OBSERVE / dry-run)");

    for (;;) {
        HealOnce(c);
        if (WaitForSingleObject(g_stopEvent, c.intervalSeconds * 1000)
                == WAIT_OBJECT_0)
            break;
    }
    Log(c, L"warden stopping");
    SetState(SERVICE_STOPPED);
}

}  // namespace

int wmain() {
    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(kServiceName), ServiceMain},
        {nullptr, nullptr},
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        // Not started by SCM -> allow a one-shot foreground heal for testing.
        Config c = LoadConfig(L"C:\\ProgramData\\binder\\warden.json");
        HealOnce(c);
        return 0;
    }
    return 0;
}
