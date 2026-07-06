// wfp_filters.h — unit W02 (apply half): user-mode WFP filter applier.
//
// NO KERNEL DRIVER (per AGENTS.md hard rule). This is pure user-mode WFP via
// fwpmu.h: FwpmEngineOpen0 / FwpmSubLayerAdd0 / FwpmFilterAdd0. A callout driver
// would buy nothing for content blocking (TLS hides the URL) and would trip the
// 2026 driver-signing problem.
//
// Idempotency: every filter and the sublayer use FIXED GUIDs (from wfp_spec.py).
// apply() deletes-by-GUID then adds, so re-running replaces and never duplicates.
// All filters are added FWPM_FILTER_FLAG_PERSISTENT | BOOT_TIME so they survive
// reboot and exist before the warden process starts.
#pragma once
#include <string>

namespace binder::wfp {

// Apply the spec at `flatSpecPath` (the pipe-delimited file emitted by
// wfp_spec.py --> *.txt). Returns 0 on success. Requires admin/SYSTEM.
int Apply(const std::wstring& flatSpecPath);

// Remove the binder sublayer and all its filters (build-time undo). The sublayer
// GUID is read from the same flat spec. Returns 0 on success.
int Remove(const std::wstring& flatSpecPath);

// True iff every filter GUID in the spec is currently present in the engine.
// Used by the W06 heal loop to decide whether a re-apply is needed.
bool Verify(const std::wstring& flatSpecPath);

}  // namespace binder::wfp
