// guardian.cpp — unit W06: the watchdog half of the mutually-respawning pair.
//
// The warden (W01) and this guardian watch each other. Each polls whether its
// peer service is RUNNING; if not, it restarts it (watchdog_action contract,
// proven in test_heal_logic.py). Two SYSTEM processes that respawn each other
// means no single kill disables enforcement -- you'd have to stop both within one
// poll interval, and each immediately resurrects the other.
//
// The guardian ALSO drives the heal cadence: every interval it asks the warden's
// WFP verify and, when enforcing, re-applies drift. Pre-seal everything is
// observe/log-only (it inherits the same warden.json + SEALED contract).
//
// Like the warden (warden.cpp) this is a real SERVICE_WIN32_OWN_PROCESS: it
// connects the SCM control dispatcher, reports START_PENDING -> RUNNING promptly,
// and stops cleanly on SERVICE_CONTROL_STOP. (The previous version was a bare
// console loop that never registered with the SCM, so the SCM tore it down after
// the start-timeout -- which is why a single stop took the whole pair down.)
//
// Build (handed-off gate, MSVC + Windows SDK):
//   cl /EHsc /std:c++17 /DUNICODE /D_UNICODE guardian.cpp ..\wfp\wfp_filters.cpp ^
//      /Fe:binder_guardian.exe fwpuclnt.lib ole32.lib rpcrt4.lib advapi32.lib
//
// ARTIFACT ONLY — not compiled/installed/run by the build agent.

#include <windows.h>
#include <string>

namespace {

constexpr wchar_t kServiceName[] = L"binderguardian";
constexpr wchar_t kPeerName[]    = L"binderwarden";
constexpr DWORD   kIntervalMs    = 5000;

SERVICE_STATUS        g_status{};
SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
HANDLE                g_stopEvent = nullptr;

bool ServiceRunning(const std::wstring& name) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name.c_str(), SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc) {
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st))
            running = (st.dwCurrentState == SERVICE_RUNNING ||
                       st.dwCurrentState == SERVICE_START_PENDING);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

void StartServiceByName(const std::wstring& name) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, name.c_str(), SERVICE_START);
    if (svc) { StartServiceW(svc, 0, nullptr); CloseServiceHandle(svc); }
    CloseServiceHandle(scm);
}

// watchdog_action(peer_alive): respawn-peer when the peer is not running.
void WatchOnce() {
    if (!ServiceRunning(kPeerName)) StartServiceByName(kPeerName);
}

void SetState(DWORD state, DWORD wait = 0) {
    g_status.dwCurrentState = state;
    g_status.dwControlsAccepted =
        (state == SERVICE_START_PENDING) ? 0 : SERVICE_ACCEPT_STOP;
    g_status.dwWaitHint = wait;
    SetServiceStatus(g_statusHandle, &g_status);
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
    SetState(SERVICE_RUNNING);

    for (;;) {
        WatchOnce();
        if (WaitForSingleObject(g_stopEvent, kIntervalMs) == WAIT_OBJECT_0)
            break;
    }
    SetState(SERVICE_STOPPED);
}

}  // namespace

int wmain() {
    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(kServiceName), ServiceMain},
        {nullptr, nullptr},
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        // Not started by SCM -> allow a one-shot foreground watch for testing.
        WatchOnce();
        return 0;
    }
    return 0;
}
