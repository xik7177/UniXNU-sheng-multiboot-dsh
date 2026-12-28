"""Rebuild a UniXNU sheng boot-12gb.img with patched unixnu.toml args.

Structure (from UniXNU scripts/unixnu/bootimg.py + ramdisk.py):

  Android boot v4 header (header_size=1584, page=4096)
  kernel = gzip.compress(combined, mtime=0) + device tree (FDT)
  combined = BootShim + UEFI FD + UNXNFAT1 packed payload
  UNXNFAT1 header: <8sQII> magic, fat_size, chunk(1 MiB), count(256)
  entry table: 256 x <II> (offset, length), offsets relative to packed payload
  each chunk: TianoCompress -e --uefi of a 1 MiB slice of the FAT volume
  ARM64 image header: 'ARM\x64' at 56, image_size (u64) at 0x10

Only chunk 179 needs recompression: both unixnu.toml args live there
(payload.img offsets 187980587 / 187981828). All other 255 compressed
chunks are copied verbatim.
"""
import argparse
import gzip
import hashlib
import struct
import subprocess
import sys
import zlib
from pathlib import Path

MAGIC = b'UNXNFAT1'
HEADER = struct.Struct('<8sQII')
ENTRY = struct.Struct('<II')
CHUNK = 1024 * 1024
PATCH_CHUNK = 179
REPLACEMENTS = [(b'dpu-scanout=2', b'dpu-scanout=0'),
                (b'fb-gpu=1', b'fb-gpu=0')]


def log(*args):
    print('[repack]', *args, flush=True)


def unpack_boot(data):
    if data[:8] != b'ANDROID!':
        raise SystemExit('boot magic missing')
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from('<4I', data, 8)
    version = struct.unpack_from('<I', data, 40)[0]
    page = 4096
    start = page * max(1, -(-header_size // page))
    kernel = data[start:start + kernel_size]
    log('header', dict(version=version, header_size=header_size, kernel_size=kernel_size,
                       ramdisk_size=ramdisk_size, os_version=os_version, start=start))
    if version < 3 or ramdisk_size:
        raise SystemExit('expected v3/v4 header with empty ramdisk slot')
    u = zlib.decompressobj(16 + zlib.MAX_WBITS)
    combined = u.decompress(kernel)
    combined += u.flush()
    if not u.eof:
        raise SystemExit('gzip stream incomplete')
    tree = u.unused_data
    if tree[:4] != b'\xd0\x0d\xfe\xed':
        raise SystemExit('appended FDT missing')
    return combined, tree, data[:start], start


def locate_packed(combined):
    # BootShim also embeds a 'UNXNFAT1UNXNRDK1' marker; pick the occurrence
    # whose header describes a valid sector-aligned FAT geometry.
    candidates = []
    i = 0
    while True:
        off = combined.find(MAGIC, i)
        if off < 0:
            break
        i = off + 1
        if off + HEADER.size > len(combined):
            continue
        magic, size, chunk, count = HEADER.unpack_from(combined, off)
        if (magic == MAGIC and chunk == CHUNK and size and size % 512 == 0
                and size <= 1024 ** 3 and count == (size + CHUNK - 1) // CHUNK
                and off + HEADER.size + ENTRY.size * count <= len(combined)):
            candidates.append((off, size, chunk, count))
    if len(candidates) != 1:
        raise SystemExit(f'expected exactly one UNXNFAT1 header, got {candidates}')
    off, size, chunk, count = candidates[0]
    table = [ENTRY.unpack_from(combined, off + HEADER.size + ENTRY.size * i)
             for i in range(count)]
    log('packed', dict(offset=off, fat_size=size, chunk=chunk, count=count))
    return off, size, chunk, count, table


def tiano(tool, mode, src, dst):
    subprocess.run([str(tool), mode, '--uefi', '-q', '-o', str(dst), str(src)],
                   check=True, capture_output=True)


def rebuild(combined, tree, header, start, tool, out_path, patch=True, orig_len=0):
    off, size, chunk, count, table = locate_packed(combined)
    packed = combined[off:]
    log('packed bytes', len(packed))

    entries = []
    new = bytearray()
    new += HEADER.pack(MAGIC, size, chunk, count)
    new += bytes(ENTRY.size * count)
    for i, (rel, length) in enumerate(table):
        if rel < HEADER.size + count * ENTRY.size or length < 8 or rel + length > len(packed):
            raise SystemExit(f'chunk {i} entry out of range: {rel},{length}')
        blob = bytes(packed[rel:rel + length])
        if i == PATCH_CHUNK and patch:
            work = Path(out_path).parent
            raw = work / f'_chunk{PATCH_CHUNK}.bin'
            comp = work / f'_chunk{PATCH_CHUNK}.new.comp'
            oldcomp = work / f'_chunk{PATCH_CHUNK}.old.comp'
            oldcomp.write_bytes(blob)
            tiano(tool, '-d', oldcomp, raw)
            data = raw.read_bytes()
            expected = min(chunk, size - i * chunk)
            if len(data) != expected:
                raise SystemExit(f'decoded chunk {i} is {len(data)}, expected {expected}')
            for old, newval in REPLACEMENTS:
                n = data.count(old)
                if not n:
                    raise SystemExit(f'{old.decode()} not found in chunk {i}')
                data = data.replace(old, newval)
                log(f'patched {old.decode()} -> {newval.decode()} x{n}')
            raw.write_bytes(data)
            tiano(tool, '-e', raw, comp)
            blob = comp.read_bytes()
            log(f'chunk {i}: {length} -> {len(blob)} compressed bytes')
        entries.append((len(new), len(blob)))
        new += blob
        new += bytes(-len(new) % 8)
    for i, (o, l) in enumerate(entries):
        ENTRY.pack_into(new, HEADER.size + ENTRY.size * i, o, l)

    # bootimg.py pads the UNXNFAT1 payload to a 4 KiB boundary before appending
    # it to BootShim + FD, so ABL copies the full span.
    pad = (-len(new)) & 0xfff
    if pad:
        new += bytes(pad)
    log('packed payload padded to', len(new), '(+%d)' % pad)

    new_combined = bytearray(combined[:off] + bytes(new))
    if new_combined[56:60] == b'ARM\x64':
        struct.pack_into('<Q', new_combined, 0x10, len(new_combined))
        log('ARM64 image_size ->', len(new_combined))
    else:
        log('WARNING: ARM64 header not found; image_size not updated')
    new_combined = bytes(new_combined)

    kernel = gzip.compress(new_combined, mtime=0) + tree
    hdr = bytearray(header)
    struct.pack_into('<I', hdr, 8, len(kernel))
    image = bytearray(hdr) + kernel
    image += bytes(-len(image) % 4096)
    # mkbootimg.py leaves one extra empty page after the (empty) ramdisk slot.
    if orig_len and len(image) < orig_len:
        image += bytes(orig_len - len(image))
    image = bytes(image)

    # verify round trip exactly like UniXNU scripts/unixnu/bootimg.py::verify
    if image[:8] != b'ANDROID!':
        raise SystemExit('verify: magic')
    ks, rs, ov, hs = struct.unpack_from('<4I', image, 8)
    if struct.unpack_from('<I', image, 40)[0] != 4 or rs != 0:
        raise SystemExit('verify: header')
    vstart = 4096 * max(1, -(-hs // 4096))
    u = zlib.decompressobj(16 + zlib.MAX_WBITS)
    if u.decompress(image[vstart:vstart + ks]) != new_combined or not u.eof or u.unused_data != tree:
        raise SystemExit('verify: gzip/firmware/FDT round trip failed')
    log('verify OK, kernel_size', ks, 'image_bytes', len(image))
    Path(out_path).write_bytes(image)
    log('sha256', hashlib.sha256(image).hexdigest())
    log('WROTE', out_path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--boot', required=True)
    ap.add_argument('--tiano', default=None)
    ap.add_argument('--out', required=True)
    ap.add_argument('--no-patch', action='store_true', help='rebuild verbatim (self-check)')
    ap.add_argument('--replace', action='append', default=[],
                    help='equal-length byte replacement OLD->NEW (repeatable)')
    a = ap.parse_args()
    if not a.no_patch and not a.tiano:
        ap.error('--tiano is required unless --no-patch')
    if a.replace:
        REPLACEMENTS.clear()  # explicit --replace replaces the default patch set
    for spec in a.replace:
        if '->' not in spec:
            ap.error('--replace needs OLD->NEW')
        old, new = spec.split('->', 1)
        o, n = old.encode(), new.encode()
        if len(o) != len(n):
            ap.error(f'--replace must be equal-length: {len(o)} != {len(n)} for {spec!r}')
        REPLACEMENTS.append((o, n))
    raw = Path(a.boot).read_bytes()
    combined, tree, header, start = unpack_boot(raw)
    rebuild(combined, tree, header, start, a.tiano, a.out,
            patch=not a.no_patch, orig_len=len(raw))


if __name__ == '__main__':
    main()
