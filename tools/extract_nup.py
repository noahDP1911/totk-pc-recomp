"""Verify and stage a TotK Switch 2 Edition 1.4.3 NUP for development."""

import argparse
import hashlib
import json
import os
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from compression import zstd

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / 'build'
CHUNK = 1 << 20
ABSENT = 0xffffffff
BASE = 0x0400F2C0115B6001
UPGRADE = 0x0100F2C0115B7001
# TotK NS2E docs/totk/notes-host-plan.md identifies this build by the NSO ModuleId.
BUILD_ID = bytes.fromhex('6fc84352f8ff29908d3e708f11be183a9593c8e6').ljust(32, b'\0')
REQUIRED_EXEFS = {'main', 'main.npdm', 'sdk', 'subsdk0', 'rtld'}
EXEFS = REQUIRED_EXEFS | {f'subsdk{i}' for i in range(1, 10)}

HEADER = struct.Struct('<4sHHQQ32sQQII16s32s')
TOC = struct.Struct('<4sIQQQQQ')
PACKAGE = struct.Struct('<QIIIIBB6xQI20x')
DIR = struct.Struct('<IIIIQ')
FILE = struct.Struct('<IIQQQ32sB15s')
CHILD = struct.Struct('<I')


def require(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True)
class Package:
    title: int
    root: int
    exefs: int
    romfs: int
    version: int
    kind: int
    flags: int
    meta: int
    meta_size: int


@dataclass(frozen=True)
class Extent:
    size: int
    offset: int
    stored: int
    digest: bytes
    codec: int


class Nup:
    """Read package trees and copy bounded payloads from a single open NUP."""

    def __init__(self, stream):
        self.stream = stream
        head = stream.read(HEADER.size)
        require(len(head) == HEADER.size, 'Truncated NUP header')
        magic, header_size, version, offset, length, digest, blob, end, count, flags, _, reserved = HEADER.unpack(head)
        require((magic, header_size, version, flags) == (b'NUP\x01', HEADER.size, 1, 0)
                and not any(reserved), 'Unsupported NUP header')
        require(end == stream.seek(0, os.SEEK_END) and offset == header_size
                and TOC.size <= length <= 128 * CHUNK and offset + length <= blob <= end and blob % 16 == 0,
                'Invalid NUP regions')
        stream.seek(offset)
        table = stream.read(length)
        require(hashlib.sha256(table).digest() == digest, 'NUP table of contents SHA-256 mismatch')
        tag, packages, dirs, files, pool, pool_size, reserved = TOC.unpack_from(table)
        require(tag == b'TOC\x01' and count == packages and count and not reserved, 'Invalid NUP table header')
        self.dir_base = TOC.size + count * PACKAGE.size
        self.file_base = self.dir_base + dirs * DIR.size
        self.child_base = self.file_base + files * FILE.size
        require(self.child_base <= pool <= pool + pool_size <= len(table)
                and (pool - self.child_base) % CHILD.size == 0, 'Invalid NUP table layout')
        self.table, self.pool, self.pool_size = table, pool, pool_size
        self.dirs, self.files = dirs, files
        self.packages = [Package(*PACKAGE.unpack_from(table, TOC.size + i * PACKAGE.size)) for i in range(count)]
        ranges = {}
        for package in self.packages:
            require(package.kind < 5 and not package.flags & ~1 and package.root < dirs
                    and all(d == ABSENT or d < dirs for d in (package.exefs, package.romfs)), 'Invalid NUP package')
            if package.meta_size:
                require(blob <= package.meta and package.meta + package.meta_size <= end, 'Invalid NUP metadata extent')
                require(package.meta not in ranges, 'Overlapping NUP metadata extents')
                ranges[package.meta] = (package.meta_size, None)
        empty = Extent(0, 0, 0, hashlib.sha256(b'').digest(), 0)
        for i in range(files):
            extent = self.extent(i)
            if extent.stored:
                require(blob <= extent.offset and extent.offset % 16 == 0 and extent.offset + extent.stored <= end,
                        'Invalid NUP file extent')
                entry = (extent.stored, extent)
                require(ranges.setdefault(extent.offset, entry) == entry, 'Conflicting shared NUP extent')
            else:
                require(extent == empty, 'Invalid empty NUP extent')
        previous_end = blob
        for start, (length, _) in sorted(ranges.items()):
            require(start >= previous_end, 'Overlapping NUP extents')
            previous_end = start + length

    def extent(self, i):
        _, _, size, offset, stored, digest, codec, reserved = FILE.unpack_from(self.table, self.file_base + i * FILE.size)
        require(codec in (0, 1) and not any(reserved) and (stored == size if codec == 0 else size > 0),
                'Invalid NUP file codec or size')
        return Extent(size, offset, stored, digest, codec)

    def children(self, directory):
        require(directory < self.dirs, 'Invalid NUP directory index')
        _, _, first, count, reserved = DIR.unpack_from(self.table, self.dir_base + directory * DIR.size)
        start = self.child_base + first * CHILD.size
        end = start + count * CHILD.size
        require(end <= self.pool and not reserved, 'Invalid NUP children array')
        previous = b''
        for (node,) in CHILD.iter_unpack(memoryview(self.table)[start:end]):
            require(node < self.dirs + self.files, 'Invalid NUP child index')
            row = (self.dir_base + node * DIR.size if node < self.dirs
                   else self.file_base + (node - self.dirs) * FILE.size)
            offset, length = struct.unpack_from('<II', self.table, row)
            require(length <= 255 and offset + length <= self.pool_size, 'Invalid NUP child name length')
            name = self.table[self.pool + offset:self.pool + offset + length]
            require(name > previous and name not in (b'.', b'..') and not any(c in name for c in b'/\\\0:'),
                    'Invalid or unsorted NUP child name')
            previous = name
            yield name.decode('utf-8'), node

    def tree(self, root):
        pending = [('', root)]
        seen = set()
        files = {}
        while pending:
            prefix, directory = pending.pop()
            require(directory not in seen and len(prefix.encode()) <= 1024, 'Invalid NUP directory tree')
            seen.add(directory)
            for name, node in self.children(directory):
                path = prefix + name
                if node < self.dirs:
                    pending.append((path + '/', node))
                else:
                    files[path] = self.extent(node - self.dirs)
        return files

    def chunks(self, extent):
        self.stream.seek(extent.offset)
        left = extent.stored
        produced = 0
        digest = hashlib.sha256()
        decoder = None
        if extent.codec:
            frame = self.stream.read(min(left, 18))
            require(zstd.get_frame_info(frame).decompressed_size == extent.size, 'Invalid NUP Zstandard content size')
            self.stream.seek(extent.offset)
            decoder = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 27})
        while left or (decoder and not decoder.needs_input and not decoder.eof):
            if decoder and not decoder.needs_input:
                source = b''
            else:
                source = self.stream.read(min(left, CHUNK))
                require(source, 'Truncated NUP payload')
                left -= len(source)
            if decoder:
                require(not decoder.eof, 'Trailing data after NUP Zstandard frame')
                data = decoder.decompress(source, min(CHUNK, extent.size - produced + 1))
            else:
                data = source
            produced += len(data)
            require(produced <= extent.size, 'NUP file exceeds declared size')
            digest.update(data)
            yield data
        require(not decoder or (decoder.eof and not decoder.unused_data), 'Invalid NUP Zstandard frame')
        require(produced == extent.size and digest.digest() == extent.digest, 'NUP file SHA-256 or size mismatch')


def files_for(nup):
    programs = [p for p in nup.packages if p.title == BASE and p.kind == 0]
    add_ons = [p for p in nup.packages if p.title == UPGRADE and p.kind == 2]
    require(len(programs) == len(add_ons) == 1, 'Expected one TotK Switch 2 program and one upgrade pack')
    program, add_on = programs[0], add_ons[0]
    for package, trees in ((program, (program.exefs, program.romfs)), (add_on, (add_on.romfs,))):
        children = {node for _, node in nup.children(package.root) if node < nup.dirs}
        require(children.issuperset(trees), 'NUP package tree is missing from its root directory')
    exefs = nup.tree(program.exefs)
    require(REQUIRED_EXEFS <= exefs.keys(), 'TotK Switch 2 ExeFS is incomplete')
    header = bytearray()
    for chunk in nup.chunks(exefs['main']):
        header.extend(chunk[:max(0, 0x60 - len(header))])
    build = bytes(header[0x40:0x60])
    require(header[:4] == b'NSO0' and build == BUILD_ID, f'Unsupported TotK Switch 2 main build ID {build.hex()}')
    romfs = nup.tree(program.romfs)
    upgrade = nup.tree(add_on.romfs)
    # This profile expects the upgrade data to be present in the program tree, as in the v0.2.0 reference dump.
    require(upgrade and all(path in romfs and (romfs[path].size, romfs[path].digest) == (item.size, item.digest)
                            for path, item in upgrade.items()), 'Upgrade RomFS does not match the program RomFS')
    return {name: exefs[name] for name in sorted(EXEFS & exefs.keys())}, romfs, len(upgrade)


def write_romfs(nup, files, folder):
    folder.mkdir()
    digest = hashlib.sha256()
    rows = []
    offset = 0
    with (folder / 'romfs.bin').open('wb') as image:
        for path, item in sorted(files.items(), key=lambda pair: pair[1].offset):
            rows.append({'path': path, 'offset': offset, 'size': item.size})
            try:
                for data in nup.chunks(item):
                    image.write(data)
                    digest.update(data)
            except (ValueError, zstd.ZstdError) as error:
                raise ValueError(f'RomFS file {path}: {error}') from error
            offset += item.size
    rows.sort(key=lambda row: row['path'])
    manifest = {'status': 'pass', 'source_format': 'nup', 'main_build_id': BUILD_ID.hex(),
                'romfs_sha256': digest.hexdigest(), 'romfs_size': offset, 'files': rows}
    (folder / 'index.json').write_text(json.dumps(manifest), encoding='utf-8')


def stage(nup, exefs, romfs, output):
    output = output.resolve()
    require(output.is_relative_to(WORK.resolve()) and output != WORK.resolve(), 'Output must be inside build/')
    require(not output.exists(), f'Output already exists: {output}')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.nup-', dir=output.parent) as temp:
        staging = Path(temp) / 'extracted'
        (staging / 'exefs').mkdir(parents=True)
        for name, item in exefs.items():
            with (staging / 'exefs' / name).open('wb') as out:
                for data in nup.chunks(item):
                    out.write(data)
        write_romfs(nup, romfs, staging / 'romfs')
        hashes = {'exefs_sha256': {name: item.digest.hex() for name, item in exefs.items()}}
        (staging / 'exefs-hashes.json').write_text(json.dumps(hashes, indent=2) + '\n', encoding='utf-8')
        staging.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--out', type=Path, help='stage verified ExeFS and RomFS in a new directory inside build/')
    args = parser.parse_args()
    try:
        with args.archive.open('rb') as source:
            nup = Nup(source)
            exefs, romfs, upgrade_count = files_for(nup)
            print(f'TotK Switch 2 Edition 1.4.3, main build {BUILD_ID.hex()[:40]}')
            if args.out:
                stage(nup, exefs, romfs, args.out)
                print(f'Verified and staged {len(exefs)} ExeFS files and {len(romfs):,} RomFS files in {args.out}')
            else:
                print(f'Validated archive metadata and main; {len(romfs):,} RomFS entries '
                      f'({upgrade_count:,} upgrade entries match by size and stored hash)')
    except (OSError, ValueError, zstd.ZstdError) as error:
        parser.exit(1, f'error: {error}\n')


if __name__ == '__main__':
    main()
