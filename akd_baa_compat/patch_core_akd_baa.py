#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Inject the akd SEP-absent BAA compat dylib into a UniXNU core checkout.

Run inside the UniXNU checkout before scripts/package.sh applies the patch series.
Adds a fourth owner-compat-inject rule (akd-baa-compat) and registers the dylib
in scripts/build-boot-runtime.py so it lands in /usr/lib/ and the trustcache.
Only the macOS (XNU_TARGET_OS_OSX) rule tables are touched; iOS is intact.
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

PATCH = Path("profiles/os/macos-27.3-26C5035r/patches/xnu-12377/owner-compat-inject.patch")
BUILDER = Path("scripts/build-boot-runtime.py")
DYLIB_SRC = Path("device/akd-baa-compat")  # staged here from the workflow before calling
DYLIB_DST = Path("scripts/akd-baa-compat")

OLD_EXEC_DEFS = '''+\t\tstatic const char kAirdropInsert[] __attribute__((section("__DATA_CONST,__const"))) =
+\t\t    "DYLD_INSERT_LIBRARIES=/usr/lib/libunixnu_airdrop_compat.dylib";
'''
NEW_EXEC_DEFS = OLD_EXEC_DEFS + '''+\t\tstatic const char kAkdArg[] __attribute__((section("__DATA_CONST,__const"))) = "akd-baa-compat";
+\t\tstatic const char kAkdPath[] __attribute__((section("__DATA_CONST,__const"))) =
+\t\t    "/System/Library/PrivateFrameworks/AuthKit.framework/Versions/A/Support/akd";
+\t\tstatic const char kAkdInsert[] __attribute__((section("__DATA_CONST,__const"))) =
+\t\t    "DYLD_INSERT_LIBRARIES=/usr/lib/libunixnu_akd_baa_compat.dylib";
'''

OLD_EXEC_RULES = '''+\t\t\t{ kAirdropArg, kAirdropPath, kAirdropInsert },
+\t\t};
+\t\tstatic int compat_enabled[3] = { -1, -1, -1 };
'''
NEW_EXEC_RULES = '''+\t\t\t{ kAirdropArg, kAirdropPath, kAirdropInsert },
+\t\t\t{ kAkdArg, kAkdPath, kAkdInsert },
+\t\t};
+\t\tstatic int compat_enabled[4] = { -1, -1, -1, -1 };
'''

OLD_AMFI_DEFS = '''+\t\tstatic const char kAirdropId[] __attribute__((section("__DATA_CONST,__const"))) = "com.apple.rapportd";
'''
NEW_AMFI_DEFS = OLD_AMFI_DEFS + '''+\t\tstatic const char kAkdArg[] __attribute__((section("__DATA_CONST,__const"))) = "akd-baa-compat";
+\t\tstatic const char kAkdId[] __attribute__((section("__DATA_CONST,__const"))) = "com.apple.akd";
'''

OLD_AMFI_RULES = '''+\t\t\t{ kAirdropArg, kAirdropId },
+\t\t};
+\t\tstatic int amfi_enabled[3] = { -1, -1, -1 };
'''
NEW_AMFI_RULES = '''+\t\t\t{ kAirdropArg, kAirdropId },
+\t\t\t{ kAkdArg, kAkdId },
+\t\t};
+\t\tstatic int amfi_enabled[4] = { -1, -1, -1, -1 };
'''

PATCH_REPLACEMENTS = [
    ("exec defs", OLD_EXEC_DEFS, NEW_EXEC_DEFS),
    ("exec rules", OLD_EXEC_RULES, NEW_EXEC_RULES),
    ("amfi defs", OLD_AMFI_DEFS, NEW_AMFI_DEFS),
    ("amfi rules", OLD_AMFI_RULES, NEW_AMFI_RULES),
]

BUILDER_ANCHOR = """            (out / 'ids-compat.json').write_bytes((ids / 'report.json').read_bytes())
"""
BUILDER_ADD = BUILDER_ANCHOR + """            # macOS: owner akd SEP-absent BAA graceful degradation (/usr/lib/libunixnu_akd_baa_compat.dylib).
            akd = work / 'akd-baa-compat'
            script('akd-baa-compat/build.py', akd, 'macos27', '--pagesize', str(pagesize))
            candidate = work / 'akd-baa-compat-addon.bin'
            script('addon-add-dir.py', addon, candidate, 'lib', akd / 'lib')
            addon = out / 'akd-baa-compat-addon.bin'
            candidate.replace(addon)
            (out / 'akd-baa-compat.json').write_bytes((akd / 'report.json').read_bytes())
"""


def recompute_hunks(text: str) -> str:
    """Recompute @@ -a,b +c,d @@ counts from each hunk body."""
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    while i < len(lines):
        m = re.match(r"^@@ -(\d+),(\d+) \+(\d+),(\d+) @@(.*)$", lines[i])
        if not m:
            out.append(lines[i])
            i += 1
            continue
        old_start, old_count, new_start, _ = (int(m.group(1)), int(m.group(2)),
                                             int(m.group(3)), int(m.group(4)))
        body: list[str] = []
        j = i + 1
        while j < len(lines) and not lines[j].startswith("@@ ") and not lines[j].startswith("diff --git "):
            body.append(lines[j])
            j += 1
        old_lines = sum(1 for l in body if l.startswith((" ", "-")))
        new_lines = sum(1 for l in body if l.startswith((" ", "+")))
        if old_lines != old_count:
            raise SystemExit(f"old hunk count mismatch at {lines[i].strip()}: {old_lines} != {old_count}")
        out.append(f"@@ -{old_start},{old_lines} +{new_start},{new_lines} @@{m.group(5)}\n")
        out.extend(body)
        i = j
    return "".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    if not DYLIB_SRC.is_dir():
        raise SystemExit(f"missing staged dylib sources at {DYLIB_SRC}")
    if DYLIB_DST.exists():
        raise SystemExit(f"{DYLIB_DST} already exists")

    patch = PATCH.read_text(encoding="utf-8")
    if "kAkdArg" in patch:
        print("patch already contains kAkdArg")
    else:
        for name, old, new in PATCH_REPLACEMENTS:
            n = patch.count(old)
            if n != 1:
                raise SystemExit(f"{name}: expected exactly 1 occurrence, found {n}")
            patch = patch.replace(old, new, 1)
            print("applied", name)
        patch = recompute_hunks(patch)

    builder = BUILDER.read_text(encoding="utf-8")
    if "akd-baa-compat/build.py" not in builder:
        n = builder.count(BUILDER_ANCHOR)
        if n != 1:
            raise SystemExit(f"builder anchor: expected 1 occurrence, found {n}")
        builder = builder.replace(BUILDER_ANCHOR, BUILDER_ADD, 1)
        print("applied builder addon registration")

    for token in ("kAkdArg", "kAkdPath", "kAkdInsert", "kAkdId",
                  "compat_enabled[4]", "amfi_enabled[4]"):
        assert token in patch, token
    assert "DYLD_INSERT_LIBRARIES=/usr/lib/libunixnu_akd_baa_compat.dylib" in patch
    assert "script('akd-baa-compat/build.py'" in builder
    print("SELF CHECK OK")

    if not args.check:
        PATCH.write_text(patch, encoding="utf-8")
        BUILDER.write_text(builder, encoding="utf-8")
        shutil.copytree(DYLIB_SRC, DYLIB_DST)
        print("WROTE", PATCH, BUILDER, DYLIB_DST)
    return 0


if __name__ == "__main__":
    sys.exit(main())
