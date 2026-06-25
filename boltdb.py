"""Minimal read-only BoltDB (bbolt) file reader.

Supports the subset of the BoltDB format needed for offline forensic parsing
of Docker's containerd image store metadata. No third-party dependencies.
"""

from __future__ import annotations

import bisect
import mmap
import struct
from pathlib import Path
from typing import Optional

# BoltDB page flags
_BRANCH_PAGE_FLAG = 0x01
_LEAF_PAGE_FLAG = 0x02
_META_PAGE_FLAG = 0x04
_FREELIST_PAGE_FLAG = 0x10

# Leaf element flags
_BUCKET_LEAF_FLAG = 0x01

# Magic number: 0xED0CDAED as little-endian uint32
_MAGIC = 0xED0CDAED


class BoltError(Exception):
    pass


class _Page:
    def __init__(self, data: bytes, page_size: int):
        self.data = data
        self.page_size = page_size
        self.id = struct.unpack_from("<Q", data, 0)[0]
        self.flags = struct.unpack_from("<H", data, 8)[0]
        self.count = struct.unpack_from("<H", data, 10)[0]
        self.overflow = struct.unpack_from("<I", data, 12)[0]

    def is_leaf(self) -> bool:
        return (self.flags & _LEAF_PAGE_FLAG) != 0

    def is_branch(self) -> bool:
        return (self.flags & _BRANCH_PAGE_FLAG) != 0

    def is_meta(self) -> bool:
        return (self.flags & _META_PAGE_FLAG) != 0

    def _read_leaf_elements(self) -> list[tuple[int, int, int, int, bytes, bytes]]:
        """Return list of (flags, pos, ksize, vsize, key, value) for leaf elements.

        BoltDB stores `pos` as an offset from the start of the element record,
        not from the data-area base.
        """
        items = []
        header_size = 16  # page header
        elem_size = 16    # leaf element header
        for i in range(self.count):
            elem_off = header_size + i * elem_size
            flags = struct.unpack_from("<I", self.data, elem_off)[0]
            pos = struct.unpack_from("<I", self.data, elem_off + 4)[0]
            ksize = struct.unpack_from("<I", self.data, elem_off + 8)[0]
            vsize = struct.unpack_from("<I", self.data, elem_off + 12)[0]
            key = self.data[elem_off + pos : elem_off + pos + ksize]
            value = self.data[elem_off + pos + ksize : elem_off + pos + ksize + vsize]
            items.append((flags, pos, ksize, vsize, key, value))
        return items

    def _read_branch_elements(self) -> list[tuple[int, bytes, int]]:
        """Return list of (pos, key, pgid) for branch elements."""
        items = []
        header_size = 16
        elem_size = 16
        for i in range(self.count):
            elem_off = header_size + i * elem_size
            pos = struct.unpack_from("<I", self.data, elem_off)[0]
            ksize = struct.unpack_from("<I", self.data, elem_off + 4)[0]
            pgid = struct.unpack_from("<Q", self.data, elem_off + 8)[0]
            key = self.data[elem_off + pos : elem_off + pos + ksize]
            items.append((pos, key, pgid))
        return items


class _Cursor:
    def __init__(self, db: "BoltDB", root_pgid: int):
        self.db = db
        self.root_pgid = root_pgid

    def get(self, key: bytes) -> Optional[bytes]:
        pgid = self.root_pgid
        while True:
            page = self.db._page(pgid)
            if page.is_leaf():
                for flags, pos, ksize, vsize, k, v in page._read_leaf_elements():
                    if k == key:
                        return v
                    if k > key:
                        return None
                return None
            elif page.is_branch():
                elements = page._read_branch_elements()
                keys = [k for _, k, _ in elements]
                idx = bisect.bisect_left(keys, key)
                if idx == len(keys) or keys[idx] != key:
                    if idx > 0:
                        idx -= 1
                pgid = elements[idx][2]
            else:
                raise BoltError(f"Unexpected page type {page.flags} at {pgid}")

    def items(self):
        """Yield all (key, value) pairs in key order."""
        yield from self._walk(self.root_pgid)

    def _walk(self, pgid: int):
        page = self.db._page(pgid)
        if page.is_leaf():
            for flags, pos, ksize, vsize, k, v in page._read_leaf_elements():
                yield k, v
        elif page.is_branch():
            for pos, k, child_pgid in page._read_branch_elements():
                yield from self._walk(child_pgid)
        else:
            raise BoltError(f"Unexpected page type {page.flags} at {pgid}")


class Bucket:
    def __init__(self, db: "BoltDB", root_pgid: int, sequence: int = 0):
        self.db = db
        self.root_pgid = root_pgid
        self.sequence = sequence

    def get(self, key: bytes) -> Optional[bytes]:
        return _Cursor(self.db, self.root_pgid).get(key)

    def items(self):
        """Yield (key, value) for all top-level keys in this bucket."""
        for k, v in _Cursor(self.db, self.root_pgid).items():
            yield k, v

    def cursor(self) -> _Cursor:
        return _Cursor(self.db, self.root_pgid)

    def get_bucket(self, name: bytes) -> Optional["Bucket"]:
        """Return a nested bucket by name."""
        v = self.get(name)
        if v is None:
            return None
        if len(v) != 16:
            raise BoltError(f"Nested bucket header has unexpected size {len(v)}")
        root = struct.unpack_from("<Q", v, 0)[0]
        seq = struct.unpack_from("<Q", v, 8)[0]
        return Bucket(self.db, root, seq)


class BoltDB:
    """Read-only access to a BoltDB (bbolt) file."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._file = open(self.path, "rb")
        try:
            self._mmap = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
        except (ValueError, OSError):
            # Empty or non-mappable file; fall back to read
            self._mmap = None
            self._data = self._file.read()

        self.page_size = self._read_page_size()
        self.meta = self._read_meta()

    def close(self):
        if self._mmap is not None:
            self._mmap.close()
        self._file.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def _read_page_size(self) -> int:
        if len(self._raw(0, 4096)) < 40:
            raise BoltError("File too small to be a BoltDB database")
        # Meta page starts with a 16-byte page header, then the meta struct.
        magic = struct.unpack_from("<I", self._raw(0, 32), 16)[0]
        if magic != _MAGIC:
            raise BoltError(f"Invalid BoltDB magic: {magic:#x}")
        return struct.unpack_from("<I", self._raw(0, 32), 24)[0]



    def _read_meta(self) -> dict:
        meta0 = self._read_meta_page(0)
        try:
            meta1 = self._read_meta_page(self.page_size)
        except BoltError:
            meta1 = meta0
        # Use the meta page with the higher transaction ID
        if meta1["txid"] > meta0["txid"]:
            return meta1
        return meta0

    def _read_meta_page(self, page_offset: int) -> dict:
        # Meta struct starts 16 bytes into the meta page (after page header).
        offset = page_offset + 16
        data = self._raw(offset, 64)
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic != _MAGIC:
            raise BoltError(f"Invalid meta magic at file offset {offset}: {magic:#x}")
        root_root = struct.unpack_from("<Q", data, 16)[0]
        root_seq = struct.unpack_from("<Q", data, 24)[0]
        return {
            "magic": magic,
            "version": struct.unpack_from("<I", data, 4)[0],
            "page_size": struct.unpack_from("<I", data, 8)[0],
            "flags": struct.unpack_from("<I", data, 12)[0],
            "root": (root_root, root_seq),
            "freelist": struct.unpack_from("<Q", data, 32)[0],
            "pgid": struct.unpack_from("<Q", data, 40)[0],
            "txid": struct.unpack_from("<Q", data, 48)[0],
            "checksum": struct.unpack_from("<Q", data, 56)[0],
        }

    def _raw(self, offset: int, size: int) -> bytes:
        if self._mmap is not None:
            return self._mmap[offset : offset + size]
        return self._data[offset : offset + size]

    def _page(self, pgid: int) -> _Page:
        offset = pgid * self.page_size
        size = self.page_size
        # Handle overflow pages? For our use, single-page reads are enough.
        data = self._raw(offset, size)
        return _Page(data, self.page_size)

    def bucket(self, name: bytes | str) -> Optional[Bucket]:
        """Return a top-level bucket by name."""
        if isinstance(name, str):
            name = name.encode("utf-8")
        root_pgid, seq = self.meta["root"]
        root_bucket = Bucket(self, root_pgid, seq)
        return root_bucket.get_bucket(name)

    def buckets(self) -> list[str]:
        """Return names of all top-level buckets."""
        root_pgid, seq = self.meta["root"]
        root = Bucket(self, root_pgid, seq)
        names = []
        for k, v in root.items():
            # Bucket entries have value length 16 (bucket header)
            if len(v) == 16:
                names.append(k.decode("utf-8", errors="replace"))
        return names
