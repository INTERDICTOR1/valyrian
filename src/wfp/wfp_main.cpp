// wfp_main.cpp — CLI wrapper for the W02 applier (handed-off, run elevated).
//   binder_wfp.exe apply  <flat_spec.txt>
//   binder_wfp.exe remove <flat_spec.txt>
//   binder_wfp.exe verify <flat_spec.txt>   (exit 0 = all present, 1 = drift)
#include "wfp_filters.h"
#include <string>
#include <cstdio>

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: binder_wfp <apply|remove|verify> <flat_spec>\n");
        return 2;
    }
    std::wstring cmd = argv[1], spec = argv[2];
    if (cmd == L"apply")  return binder::wfp::Apply(spec);
    if (cmd == L"remove") return binder::wfp::Remove(spec);
    if (cmd == L"verify") return binder::wfp::Verify(spec) ? 0 : 1;
    std::fprintf(stderr, "unknown command\n");
    return 2;
}
