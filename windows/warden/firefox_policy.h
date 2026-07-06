#pragma once
// firefox_policy.h — Firefox enterprise policy verify/apply for the warden heal loop.
//
// Verify reads the Mozilla GPO registry keys the generator emits. Apply re-imports
// the pinned .reg from ProgramData (idempotent set-to-target).

#include <string>

namespace binder::firefox {

// True when DNSOverHTTPS is disabled+locked and private browsing is disabled.
bool Verify();

// reg import <regPath>. Returns 0 on success, Win32/process exit code otherwise.
int Apply(const std::wstring& regPath);

}  // namespace binder::firefox
