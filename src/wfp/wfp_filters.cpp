// wfp_filters.cpp — unit W02 (apply half). User-mode WFP applier.
//
// Build (handed-off gate, needs MSVC + Windows SDK, run elevated):
//   cl /EHsc /std:c++17 /DUNICODE /D_UNICODE wfp_filters.cpp wfp_main.cpp ^
//      /Fe:binder_wfp.exe fwpuclnt.lib ole32.lib
//
// This file is an artifact. The build agent does NOT compile or run it (no MSVC
// here, and applying filters is a privileged machine change). The data it
// consumes (the flat spec) is unit-tested by windows/gen/test_wfp_spec.py.

#include "wfp_filters.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <rpc.h>

#include <cstdio>
#include <cstring>
#include <deque>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>

#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(lib, "ws2_32.lib")

namespace binder::wfp {
namespace {

// Fixed provider that owns every binder WFP object, so the sublayer and all
// filters are grouped, queryable, and removable by one provider key. It is NOT
// carried in the flat spec (spec format unchanged) — a stable constant here.
static const GUID kProviderGuid =
    {0xb14de401, 0x0000, 0x4000, {0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02}};
static const wchar_t kProviderName[] = L"Binder WFP Provider";

struct SpecRow {
    std::string name, action, weightHex, family, proto, rport, rip, appid, guid;
};

struct Spec {
    std::string sublayerGuid, sublayerName;
    std::vector<SpecRow> rows;
};

std::vector<std::string> Split(const std::string& s, char d) {
    std::vector<std::string> out;
    std::string cur;
    std::istringstream is(s);
    while (std::getline(is, cur, d)) out.push_back(cur);
    return out;
}

bool LoadFlat(const std::wstring& path, Spec& spec) {
    std::ifstream f(path);
    if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        auto parts = Split(line, '|');
        if (parts[0] == "S" && parts.size() >= 3) {
            spec.sublayerGuid = parts[1];
            spec.sublayerName = parts[2];
        } else if (parts[0] == "F" && parts.size() >= 10) {
            spec.rows.push_back({parts[1], parts[2], parts[3], parts[4],
                                 parts[5], parts[6], parts[7], parts[8],
                                 parts[9]});
        }
    }
    return !spec.sublayerGuid.empty();
}

// Parse "{8-4-4-4-12}" GUID text into a GUID.
bool ToGuid(const std::string& s, GUID& g) {
    // UuidFromString* expects the bare hyphenated form WITHOUT braces; the spec
    // wraps GUIDs in {...}, so strip a surrounding pair if present.
    std::string t = s;
    if (t.size() >= 2 && t.front() == '{' && t.back() == '}')
        t = t.substr(1, t.size() - 2);
    std::wstring w(t.begin(), t.end());
    return UuidFromStringW(reinterpret_cast<RPC_WSTR>(
               const_cast<wchar_t*>(w.c_str())), &g) == RPC_S_OK;
}

std::wstring Widen(const std::string& s) { return std::wstring(s.begin(), s.end()); }

// Add the two ALE connect layers a condition should apply to. If family is "v4"
// or "v6" we pin one; "*" means apply to both.
std::vector<GUID> LayersFor(const std::string& family) {
    if (family == "v4") return {FWPM_LAYER_ALE_AUTH_CONNECT_V4};
    if (family == "v6") return {FWPM_LAYER_ALE_AUTH_CONNECT_V6};
    return {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6};
}

UINT8 IpProtoOf(const std::string& proto) {
    if (proto == "udp") return IPPROTO_UDP;
    return IPPROTO_TCP;  // default tcp
}

// Build the condition array for one filter row + one layer. Returns false if this
// filter should NOT be added on this layer — specifically when the row carries a
// remote IP whose family doesn't match the layer (a v4 address on the v6 layer or
// vice versa), or the address is unparseable. The caller then skips it cleanly,
// instead of emitting a bogus all-zero v6 match.
bool BuildConditions(const SpecRow& r, const GUID& layer,
                     std::vector<FWPM_FILTER_CONDITION0>& conds,
                     std::deque<FWP_BYTE_ARRAY16>& v6store,
                     std::vector<FWP_BYTE_BLOB*>& blobsToFree) {
    const bool layerIsV6 = (layer == FWPM_LAYER_ALE_AUTH_CONNECT_V6);

    if (r.proto != "*") {
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_UINT8;
        c.conditionValue.uint8 = IpProtoOf(r.proto);
        conds.push_back(c);
    }
    if (r.rport != "*") {
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_UINT16;
        c.conditionValue.uint16 = static_cast<UINT16>(std::stoi(r.rport));
        conds.push_back(c);
    }
    if (r.rip != "*") {
        in_addr a4{};
        in6_addr a6{};
        const bool is4 = inet_pton(AF_INET, r.rip.c_str(), &a4) == 1;
        const bool is6 = !is4 && inet_pton(AF_INET6, r.rip.c_str(), &a6) == 1;
        if (!is4 && !is6) {
            std::fprintf(stderr, "  skip: unparseable remote_ip '%s' (row '%s')\n",
                         r.rip.c_str(), r.name.c_str());
            return false;
        }
        // Emit the address condition only on the matching family's layer.
        if (is4 == layerIsV6) return false;  // v4-on-v6 or v6-on-v4 -> skip layer
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        c.matchType = FWP_MATCH_EQUAL;
        if (is6) {
            v6store.emplace_back();
            FWP_BYTE_ARRAY16& arr = v6store.back();
            std::memcpy(arr.byteArray16, &a6, 16);
            c.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
            c.conditionValue.byteArray16 = &arr;
        } else {
            c.conditionValue.type = FWP_UINT32;
            c.conditionValue.uint32 = ntohl(a4.s_addr);
        }
        conds.push_back(c);
    }
    if (r.appid != "*") {
        FWP_BYTE_BLOB* appBlob = nullptr;
        std::wstring wpath = Widen(r.appid);
        if (FwpmGetAppIdFromFileName0(wpath.c_str(), &appBlob) == ERROR_SUCCESS) {
            FWPM_FILTER_CONDITION0 c{};
            c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
            c.conditionValue.byteBlob = appBlob;
            conds.push_back(c);
            blobsToFree.push_back(appBlob);
        }
    }
    return true;
}

// Add the binder provider (persistent). FWP_E_ALREADY_EXISTS is success.
DWORD AddProvider(HANDLE engine) {
    FWPM_PROVIDER0 provider{};
    provider.providerKey = kProviderGuid;
    provider.displayData.name = const_cast<wchar_t*>(kProviderName);
    provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    DWORD r = FwpmProviderAdd0(engine, &provider, nullptr);
    if (r == FWP_E_ALREADY_EXISTS) return ERROR_SUCCESS;
    return r;
}

// Add the binder sublayer (persistent, owned by the provider). FWP_E_ALREADY_EXISTS
// is success (idempotent re-apply).
DWORD EnsureSublayer(HANDLE engine, const GUID& slGuid,
                     const std::string& nameUtf8) {
    FWPM_SUBLAYER0 sl{};
    std::wstring name = Widen(nameUtf8);
    sl.subLayerKey = slGuid;
    sl.displayData.name = name.data();
    sl.providerKey = const_cast<GUID*>(&kProviderGuid);
    sl.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sl.weight = 0x8000;
    DWORD r = FwpmSubLayerAdd0(engine, &sl, nullptr);
    if (r == FWP_E_ALREADY_EXISTS) return ERROR_SUCCESS;
    return r;
}

}  // namespace

int Apply(const std::wstring& flatSpecPath) {
    Spec spec;
    if (!LoadFlat(flatSpecPath, spec)) {
        std::fprintf(stderr, "Apply: cannot read/parse spec '%ls'\n",
                     flatSpecPath.c_str());
        return ERROR_FILE_NOT_FOUND;
    }

    GUID slGuid{};
    if (!ToGuid(spec.sublayerGuid, slGuid)) {
        std::fprintf(stderr, "Apply: invalid sublayer GUID '%s'\n",
                     spec.sublayerGuid.c_str());
        return ERROR_INVALID_PARAMETER;
    }

    HANDLE engine = nullptr;
    DWORD rc = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, nullptr,
                              &engine);
    if (rc != ERROR_SUCCESS) {
        std::fprintf(stderr, "FwpmEngineOpen0 failed: 0x%08lx\n", rc);
        return rc;
    }

    // One transaction: provider + sublayer + every filter commit together, or
    // nothing does. On any failure we abort -> no partial state on the machine.
    rc = FwpmTransactionBegin0(engine, 0);
    if (rc != ERROR_SUCCESS) {
        std::fprintf(stderr, "FwpmTransactionBegin0 failed: 0x%08lx\n", rc);
        FwpmEngineClose0(engine);
        return rc;
    }

    rc = AddProvider(engine);
    if (rc != ERROR_SUCCESS) {
        std::fprintf(stderr, "FwpmProviderAdd0 failed: 0x%08lx\n", rc);
        FwpmTransactionAbort0(engine);
        FwpmEngineClose0(engine);
        return rc;
    }

    rc = EnsureSublayer(engine, slGuid, spec.sublayerName);
    if (rc != ERROR_SUCCESS) {
        std::fprintf(stderr, "FwpmSubLayerAdd0 failed: 0x%08lx\n", rc);
        FwpmTransactionAbort0(engine);
        FwpmEngineClose0(engine);
        return rc;
    }

    for (const auto& r : spec.rows) {
        GUID fGuid{};
        if (!ToGuid(r.guid, fGuid)) {
            std::fprintf(stderr, "ToGuid(filter '%s' guid '%s') failed\n",
                         r.name.c_str(), r.guid.c_str());
            FwpmTransactionAbort0(engine);
            FwpmEngineClose0(engine);
            return ERROR_INVALID_PARAMETER;
        }

        for (const GUID& layer : LayersFor(r.family)) {
            const bool layerIsV6 = (layer == FWPM_LAYER_ALE_AUTH_CONNECT_V6);
            std::vector<FWPM_FILTER_CONDITION0> conds;
            std::deque<FWP_BYTE_ARRAY16> v6store;     // backs v6 byteArray16 ptrs
            std::vector<FWP_BYTE_BLOB*> blobs;

            if (!BuildConditions(r, layer, conds, v6store, blobs)) {
                for (auto* b : blobs) FwpmFreeMemory0(reinterpret_cast<void**>(&b));
                continue;  // not applicable to this layer (e.g. v4 IP on v6)
            }

            FWPM_FILTER0 filter{};
            std::wstring name = Widen(r.name);
            filter.filterKey = fGuid;
            // family="*" rows add a filter on BOTH layers; give the v6 one a
            // distinct, deterministic sibling key so the two keys don't collide.
            if (layerIsV6 && r.family == "*") filter.filterKey.Data4[7] ^= 0x01;
            filter.displayData.name = name.data();
            filter.providerKey = const_cast<GUID*>(&kProviderGuid);
            filter.layerKey = layer;
            filter.subLayerKey = slGuid;
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = (r.action == "permit") ? 0x0F : 0x05;
            filter.action.type = (r.action == "permit") ? FWP_ACTION_PERMIT
                                                         : FWP_ACTION_BLOCK;
            filter.numFilterConditions = static_cast<UINT32>(conds.size());
            filter.filterCondition = conds.empty() ? nullptr : conds.data();
            filter.flags = FWPM_FILTER_FLAG_PERSISTENT;  // persistent only

            // idempotent replace: drop a prior same-key filter (ignore not-found).
            FwpmFilterDeleteByKey0(engine, &filter.filterKey);

            UINT64 id = 0;
            rc = FwpmFilterAdd0(engine, &filter, nullptr, &id);

            for (auto* b : blobs) FwpmFreeMemory0(reinterpret_cast<void**>(&b));

            if (rc != ERROR_SUCCESS) {
                std::fprintf(stderr,
                    "FwpmFilterAdd0 failed: row='%s' action=%s layer=%s rc=0x%08lx\n",
                    r.name.c_str(), r.action.c_str(),
                    layerIsV6 ? "v6" : "v4", rc);
                FwpmTransactionAbort0(engine);
                FwpmEngineClose0(engine);
                return rc;
            }
        }
    }

    rc = FwpmTransactionCommit0(engine);
    if (rc != ERROR_SUCCESS) {
        std::fprintf(stderr, "FwpmTransactionCommit0 failed: 0x%08lx\n", rc);
        FwpmTransactionAbort0(engine);
        FwpmEngineClose0(engine);
        return rc;
    }

    FwpmEngineClose0(engine);
    return 0;
}

int Remove(const std::wstring& flatSpecPath) {
    Spec spec;
    if (!LoadFlat(flatSpecPath, spec)) return ERROR_FILE_NOT_FOUND;
    HANDLE engine = nullptr;
    if (FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, nullptr,
                        &engine) != ERROR_SUCCESS)
        return GetLastError();
    for (const auto& r : spec.rows) {
        GUID g{};
        if (ToGuid(r.guid, g)) {
            FwpmFilterDeleteByKey0(engine, &g);
            g.Data4[7] ^= 0x01;  // the v6 sibling key
            FwpmFilterDeleteByKey0(engine, &g);
        }
    }
    GUID slGuid{};
    if (ToGuid(spec.sublayerGuid, slGuid)) FwpmSubLayerDeleteByKey0(engine, &slGuid);
    // Tear down the provider last (after its sublayer + filters are gone).
    FwpmProviderDeleteByKey0(engine, &kProviderGuid);
    FwpmEngineClose0(engine);
    return 0;
}

bool Verify(const std::wstring& flatSpecPath) {
    Spec spec;
    if (!LoadFlat(flatSpecPath, spec)) return false;
    HANDLE engine = nullptr;
    if (FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, nullptr,
                        &engine) != ERROR_SUCCESS)
        return false;
    bool ok = true;
    for (const auto& r : spec.rows) {
        GUID g{};
        FWPM_FILTER0* f = nullptr;
        if (!ToGuid(r.guid, g) ||
            FwpmFilterGetByKey0(engine, &g, &f) != ERROR_SUCCESS) {
            ok = false;
            break;
        }
        if (f) FwpmFreeMemory0(reinterpret_cast<void**>(&f));
    }
    FwpmEngineClose0(engine);
    return ok;
}

}  // namespace binder::wfp
