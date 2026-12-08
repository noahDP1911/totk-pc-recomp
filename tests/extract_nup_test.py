"""Synthetic NUP cases for the developer extractor. Run with Python 3.14."""
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from compression import zstd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import extract_nup as nup
import romfs_index


def archive(*, bad_digest=False, trailing=False, asset_name=b'asset'):
    """The program has one compressed asset. The upgrade shares its extent."""
    main = b'NSO0' + bytes(60) + nup.BUILD_ID
    asset = b'raw asset data' * 500
    modules = sorted(nup.REQUIRED_EXEFS)
    names = [name.encode() for name in modules] + [asset_name]
    payloads = [main if name == 'main' else name.encode() for name in modules] + [asset]
    dirs = [(b'', (1, 2)), (b'exefs', range(5, 10)), (b'romfs', (10,)), (b'', (4,)), (b'romfs', (10,))]
    strings, child_bytes, dir_bytes = bytearray(), bytearray(), bytearray()

    def name_ref(name):
        start = len(strings)
        strings.extend(name)
        return start, len(name)

    for name, nodes in dirs:
        dir_bytes.extend(nup.DIR.pack(*name_ref(name), len(child_bytes) // 4, len(nodes), 0))
        for node in nodes:
            child_bytes.extend(nup.CHILD.pack(node))

    packages = (nup.PACKAGE.pack(nup.BASE, 0, 1, 2, 0, 0, 0, 0, 0)
                + nup.PACKAGE.pack(nup.UPGRADE, 3, nup.ABSENT, 4, 0, 2, 0, 0, 0))
    pool = nup.TOC.size + len(packages) + len(dir_bytes) + len(names) * nup.FILE.size + len(child_bytes)
    table_at = nup.HEADER.size
    name_refs = [name_ref(name) for name in names]
    table_size = pool + len(strings)
    blob = bytearray()
    blob_at = (table_at + table_size + 15) & ~15
    files = bytearray()
    for i, (name, data) in enumerate(zip(name_refs, payloads)):
        is_asset = i == len(names) - 1
        stored = zstd.compress(data) if is_asset else data
        if is_asset and trailing:
            stored += b'extra'
        digest = hashlib.sha256(data).digest()
        if is_asset and bad_digest:
            digest = bytes(32)
        blob.extend(bytes(-len(blob) % 16))
        files.extend(nup.FILE.pack(*name, len(data), blob_at + len(blob), len(stored),
                                   digest, int(is_asset), bytes(15)))
        blob.extend(stored)
    toc = nup.TOC.pack(b'TOC\x01', 2, len(dirs), len(names), pool, len(strings), 0)
    table = toc + packages + dir_bytes + files + child_bytes + strings
    header = nup.HEADER.pack(b'NUP\x01', table_at, 1, table_at, len(table), hashlib.sha256(table).digest(),
                             blob_at, blob_at + len(blob), 2, 0, bytes(16), bytes(32))
    return header + table + bytes(blob_at - table_at - len(table)) + blob, asset


class ExtractNupTest(unittest.TestCase):
    def test_extract_and_build_index(self):
        raw, asset = archive()
        reader = nup.Nup(io.BytesIO(raw))
        exefs, romfs, count = nup.files_for(reader)
        self.assertEqual(count, 1)
        with tempfile.TemporaryDirectory() as tmp, patch.object(nup, 'WORK', Path(tmp)):
            out = Path(tmp) / 'extracted'
            nup.stage(reader, exefs, romfs, out)
            self.assertEqual((out / 'romfs' / 'romfs.bin').read_bytes(), asset)
            hashes = json.loads((out / 'exefs-hashes.json').read_text(encoding='utf-8'))['exefs_sha256']
            self.assertEqual(hashes['main'], hashlib.sha256((out / 'exefs' / 'main').read_bytes()).hexdigest())
            count, _, _ = romfs_index.write(out / 'romfs', out)
            self.assertEqual(count, 1)

    def test_bad_toc_hash(self):
        raw, _ = archive()
        raw = bytearray(raw)
        raw[nup.HEADER.size] ^= 1
        with self.assertRaisesRegex(ValueError, 'table of contents SHA-256'):
            nup.Nup(io.BytesIO(raw))

    def test_invalid_name(self):
        raw, _ = archive(asset_name=b'..')
        reader = nup.Nup(io.BytesIO(raw))
        with self.assertRaisesRegex(ValueError, 'child name'):
            nup.files_for(reader)

    def test_failed_stage_leaves_no_output(self):
        for options, message in (({'bad_digest': True}, 'SHA-256'), ({'trailing': True}, 'Zstandard')):
            with self.subTest(**options):
                raw, _ = archive(**options)
                reader = nup.Nup(io.BytesIO(raw))
                exefs, romfs, _ = nup.files_for(reader)
                with tempfile.TemporaryDirectory() as tmp, patch.object(nup, 'WORK', Path(tmp)):
                    out = Path(tmp) / 'extracted'
                    with self.assertRaisesRegex(ValueError, message):
                        nup.stage(reader, exefs, romfs, out)
                    self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == '__main__':
    unittest.main()
