#!/usr/bin/env python3
"""Add a macOS `akd` owner-compat injection rule to UniXNU's owner-compat-inject.patch.

Run inside the UniXNU checkout before scripts/package.sh applies the patch series.
Reuses the existing macOS libunixnu_ids_compat.dylib (software P-256 / Kyber1024
fallbacks + SEP-absent BAA degradation + FTAuthKitManager anisette header hooks)
so no new dylib has to be built.

Only the macOS (XNU_TARGET_OS_OSX) rule tables are touched; the iOS branch is
left byte-for-byte intact. Hunk headers are recomputed from the resulting body.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

PATCH = Path("profiles/os/macos-27.3-26C5035r/patches/xnu-12377/owner-compat-inject.patch")

# --- exec_extract_strings(): add a fourth kCompatRules entry -----------------
OLD_DEFS = '''+\t\tstatic const char kAirdropInsert[] __attribute__((section("__DATA_CONST,__const"))) =
+\t\t    "DYLD_INSERT_LIBRARIES=/usr/lib/libunixnu_airdrop_compat.dylib";
'''
NEW_DEFS = OLD_DEFS + '''+\t\tstatic const char kAuthArg[] __attribute__((section("__DATA_CONST,__const"))) = "auth-compat";
+\t\tstatic const char kAuthPath[] __attribute__((section("__DATA_CONST,__const"))) =
+\t\t    "/System/Library/PrivateFrameworks/AuthKit.framework/Versions/A/Support/akd";
+\t\tstatic const char kAuthInsert[] __attribute__((section("__DATA_CONST,__const"))) =
+\t\t    "DYLD_INSERT_LIBRARIES=/usr/lib/libunixnu_ids_compat.dylib";
'''

OLD_RULES = '''+\t\t\t{ kAirdropArg, kAirdropPath, kAirdropInsert },
+\t\t};
+\t\tstatic int compat_enabled[3] = { -1, -1, -1 };
'''
NEW_RULES = '''+\t\t\t{ kAirdropArg, kAirdropPath, kAirdropInsert },
+\t\t\t{ kAuthArg, kAuthPath, kAuthInsert },
+\t\t};
+\t\tstatic int compat_enabled[4] = { -1, -1, -1, -1 };
'''

# --- __mac_syscall(): add a fourth AMFI code-signing identity ---------------
OLD_AMFI_DEFS = '''+\t\tstatic const char kAirdropId[] __attribute__((section("__DATA_CONST,__const"))) = "com.apple.rapportd";
'''
NEW_AMFI_DEFS = OLD_AMFI_DEFS + '''+\t\tstatic const char kAuthId[] __attribute__((section("__DATA_CONST,__const"))) = "com.apple.akd";
'''

OLD_AMFI_RULES = '''+\t\t\t{ kAirdropArg, kAirdropId },
+\t\t};
+\t\tstatic int amfi_enabled[3] = { -1, -1, -1 };
'''
NEW_AMFI_RULES = '''+\t\t\t{ kAirdropArg, kAirdropId },
+\t\t\t{ kAuthArg, kAuthId },
+\t\t};
+\t\tstatic int amfi_enabled[4] = { -1, -1, -1, -1 };
'''

REPLACEMENTS = [
    ("exec defs", OLD_DEFS, NEW_DEFS),
    ("exec rules", OLD_RULES, NEW_RULES),
    ("amfi defs", OLD_AMFI_DEFS, NEW_AMFI_DEFS),
    ("amfi rules", OLD_AMFI_RULES, NEW_AMFI_RULES),
]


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
    ap.add_argument("--patch", type=Path, default=PATCH)
    ap.add_argument("--check", action="store_true", help="only verify, do not write")
    args = ap.parse_args()

    p = args.patch
    text = p.read_text(encoding="utf-8")
    if "kAuthArg" in text:
        print("already patched (kAuthArg present)")
        return 0
    for name, old, new in REPLACEMENTS:
        n = text.count(old)
        if n != 1:
            raise SystemExit(f"{name}: expected exactly 1 occurrence, found {n}")
        text = text.replace(old, new, 1)
        print("applied", name)
    text = recompute_hunks(text)
    if not args.check:
        p.write_text(text, encoding="utf-8")
        print("WROTE", p)
    # self check
    lines = text.splitlines()
    for l in lines:
        m = re.match(r"^@@ -(\d+),(\d+) \+(\d+),(\d+) @@", l)
        if m:
            print("  hunk", l.strip()[:60])
    for token in ("kAuthArg", "kAuthPath", "kAuthInsert", "kAuthId",
                  "compat_enabled[4]", "amfi_enabled[4]"):
        assert token in text, token
    assert "DYLD_INSERT_LIBRARIES=/usr/lib/libunixnu_ids_compat.dylib" in text
    print("SELF CHECK OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
