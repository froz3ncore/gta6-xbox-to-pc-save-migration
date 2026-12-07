"""Zero-bundled-key ASAV v1/v2 inspection, AES-256-CTR + LZ4 decryption, and JSAV v3 diffing.

Security & compliance boundaries:
- No game encryption keys, counters, or proprietary assets are embedded in this module.
- Key material is supplied at runtime by the caller (--key-file or GTA6_PREP_KEY_FILE) and is never
  written to reports, logs, or manifests.
- All outputs use atomic no-overwrite publication and refuse to write inside the input evidence tree.
- Works with Python's standard library alone (FIPS-197 AES-256-CTR fallback) and automatically uses
  `cryptography` if installed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .core import PrepError, sha256_file, utc_now, validate_output_path

ASAV_HEADER_SIZE = 0x170
ASAV_TRAILER_SIZE = 32
ASAV_CHECKSUM_SEED = 0x4BF672ED
ASAV_FLAG_ENCRYPTED = 0x80
SGH_SIZE = 296
SGH_SUPPORTED_VERSIONS = frozenset({6})
AUTOSAVE_SLOT = 15
MAX_KEY_FILE_BYTES = 512 * 1024
MAX_JSAV_BYTES = 64 * 1024 * 1024

KNOWN_JSAV_SECTION_ROLES: dict[int, str] = {
    0x0635CBD9: "Statistics & 100% completion",
    0xD3F59A5E: "Inventory & money ledgers",
    0x5299E475: "Completion list",
    0xDBF71C51: "Compendium",
    0xE4FCC5FA: "Collectible tables",
    0x6DF5D2CF: "Story cheat unlocks A",
    0x7F587594: "Story cheat unlocks B",
}

STAT_ROOT_KEY = "$0x7a47cb05"
STAT_BLOCK_KEY = "$0x0635cbd9"
STAT_TABLE_BASE = "$0x50983a95"
STAT_TABLE_QUAL = "$0x592f1d24"
STAT_TABLE_OWNER = "$0xe93457ea"
STAT_COL_BASE = "$0x92f37a48"
STAT_COL_QUAL = "$0x4d20ff5b"
STAT_COL_OWNER = "$0x46be9d78"
STAT_COL_VAL = "$0x450ce2f0"
STAT_GROUP_FLOAT = "$0x0d49085d"
STAT_GROUP_INT64 = "$0x97232209"
STAT_INT_GROUPS = (
    "$0x085ee24c",
    "$0x40ee3695",
    "$0x97232209",
    "$0x35e4daa8",
    "$0xa17a2c2b",
    "$0x456ae73c",
)


def joaat(name: str) -> int:
    """Standard unsigned-byte Jenkins one-at-a-time hash."""
    h = 0
    for b in name.encode("utf-8"):
        h = (h + b) & 0xFFFFFFFF
        h = (h + (h << 10)) & 0xFFFFFFFF
        h ^= h >> 6
    h = (h + (h << 3)) & 0xFFFFFFFF
    h ^= h >> 11
    return (h + (h << 15)) & 0xFFFFFFFF


def joaat_signed(data: bytes | bytearray | memoryview, seed: int = 0) -> int:
    """Signed-byte Jenkins one-at-a-time hash used by ASAV headers and Save Game Header blobs."""
    h = seed & 0xFFFFFFFF
    for raw in data:
        signed = raw - 256 if raw > 127 else raw
        h = (h + signed) & 0xFFFFFFFF
        h = (h + (h << 10)) & 0xFFFFFFFF
        h ^= h >> 6
    h = (h + (h << 3)) & 0xFFFFFFFF
    h ^= h >> 11
    return (h + (h << 15)) & 0xFFFFFFFF


def _h(value: str | int) -> int:
    return joaat(value) if isinstance(value, str) else (value & 0xFFFFFFFF)


HASH_TOTAL_PROGRESS_MADE = joaat("totalprogressmade")
HASH_OWNER_STORY000 = joaat("story000")
HASH_MONEY_BANK = joaat("moneyownednowbank")
HASH_MONEY_POCKET = joaat("moneyownednowpocket")
HASH_MONEY_SAVINGS = joaat("moneyownednowsavings")


@dataclass(frozen=True)
class ChecklistSpec:
    key: str
    qualifier_hash: int
    target: int
    unit: str
    counter: tuple[int, int, int] | None = None


def _spec(
    key: str,
    qual: str | int,
    target: int,
    unit: str = "count",
    counter: tuple[str | int, str | int, str | int] | None = None,
) -> ChecklistSpec:
    resolved_counter = (
        (_h(counter[0]), _h(counter[1]), _h(counter[2])) if counter is not None else None
    )
    return ChecklistSpec(key=key, qualifier_hash=_h(qual), target=target, unit=unit, counter=resolved_counter)


CHECKLIST_SPECS: tuple[ChecklistSpec, ...] = (
    _spec("story", "story", 100, "percent"),
    _spec("optionaltasks", "optionaltasks", 100, "count", ("sidetaskscompleted", 0, HASH_OWNER_STORY000)),
    _spec("gangs", "allgangs", 39, "count", ("ganglocationscleared", "allgangs", HASH_OWNER_STORY000)),
    _spec("bankjobs", "bankrobbery", 22, "count", (0x85209C63, "bankrobbery", HASH_OWNER_STORY000)),
    _spec("paydayloans", "paydayloanrobbery", 7, "count", (0x85209C63, "paydayloanrobbery", HASH_OWNER_STORY000)),
    _spec("smashngrabs", "smashngrabsrobbery", 34, "count", (0x85209C63, "smashngrabsrobbery", HASH_OWNER_STORY000)),
    _spec("stickups", "holdupsrobbery", 50, "count", (0x85209C63, "holdupsrobbery", HASH_OWNER_STORY000)),
    _spec("narcotics", "solddrugs", 100000, "dollars", ("lifetimemoneyearned", "solddrugs", HASH_OWNER_STORY000)),
    _spec("jewelry", "soldjewelry", 100000, "dollars", ("lifetimemoneyearned", "soldjewelry", HASH_OWNER_STORY000)),
    _spec("markedbills", "soldcash", 250000, "dollars", ("lifetimemoneyearned", "soldcash", HASH_OWNER_STORY000)),
    _spec("vaults", "bankvaultrobbed", 8, "count", ("robbedvaultsunique", 0, HASH_OWNER_STORY000)),
    _spec("vehiclesfenced", "soldvehicles", 200000, "dollars", ("lifetimemoneyearned", "soldvehicles", HASH_OWNER_STORY000)),
    _spec("kenton", "soldkentontreasures", 5, "count", ("numcollected", "collectiblesetscompleted", HASH_OWNER_STORY000)),
    _spec("cardsets", "soldsportscards", 15),
    _spec("waink", "wainklocations", 100),
    _spec("underwater", 0x3C1FF692, 33),
    _spec("magazines", "booksandmagazines", 30),
    _spec("meditation", "uniquemeditations", 15, "count", ("uniquemeditations", 0, HASH_OWNER_STORY000)),
    _spec("flamingos", 0x66D7B9DD, 100),
    _spec("playlists", 0x69ED6ABB, 2),
    _spec("styles", "styles", 70),
    _spec("races", "uniqueraceswon", 30, "count", ("uniqueraceswon", 0, HASH_OWNER_STORY000)),
    _spec("racechallenges", "racechallenges", 10, "count", ("numgoldmedals", "racechallenges", HASH_OWNER_STORY000)),
    _spec("shootingranges", "shootingrangegoldmedals", 42, "count", ("shootingrangegoldmedals", 0, HASH_OWNER_STORY000)),
    _spec("videogames", "arcadegameany", 4, "count", (0x40AF8ECA, 0, "arcadegameany")),
    _spec("pool", "pool", 5, "count", ("opponentsdefeated", "pool", HASH_OWNER_STORY000)),
    _spec("minigolf", "golfcoursescompleted", 2, "count", ("golfcoursescompleted", 0, HASH_OWNER_STORY000)),
    _spec("hoops", "basketballhoopalllocations", 90, "count", ("hoopscored", "basketballhoopalllocations", HASH_OWNER_STORY000)),
    _spec("drones", "droneracesroutescompleted", 42, "count", ("droneracesroutescompleted", 0, HASH_OWNER_STORY000)),
    _spec("stunts", "totalstunts", 300, "count", ("uniquestuntscompleted", "totalstunts", HASH_OWNER_STORY000)),
    _spec("challenges", "challengescompleted", 70, "count", ("challengescompleted", 0, HASH_OWNER_STORY000)),
    _spec("bret", 0xA49F352B, 15, "count", (0xA49F352B, "cs_bret_vogel", HASH_OWNER_STORY000)),
    _spec("vehicles", "vehiclesdiscovered", 200, "count", ("studied", 0x2B12592F, HASH_OWNER_STORY000)),
    _spec("weapons", "weaponsdiscovered", 50, "count", ("studied", 0x8DC8C123, HASH_OWNER_STORY000)),
    _spec("animals", "animalsdiscovered", 100, "count", ("studied", "animals", HASH_OWNER_STORY000)),
)

CHECKLIST_BY_QUAL = {item.qualifier_hash: item for item in CHECKLIST_SPECS}
CHECKLIST_BY_COUNTER = {item.counter: item for item in CHECKLIST_SPECS if item.counter is not None}


# ---------------------------------------------------------------------------
# Pure-Python FIPS-197 AES-256-CTR (used automatically if `cryptography` is absent)
# ---------------------------------------------------------------------------

_SBOX = bytes(
    [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
    ]
)

_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_XTIME = tuple(((i << 1) ^ 0x1B) & 0xFF if i & 0x80 else (i << 1) for i in range(256))


def _aes256_expand_key(key: bytes) -> list[list[int]]:
    if len(key) != 32:
        raise PrepError(f"AES-256 key must be 32 bytes, got {len(key)}")
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 8], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        elif i % 8 == 4:
            t = [_SBOX[b] for b in t]
        prev = w[i - 8]
        w.append([prev[j] ^ t[j] for j in range(4)])
    return [w[r * 4] + w[r * 4 + 1] + w[r * 4 + 2] + w[r * 4 + 3] for r in range(15)]


def _aes256_encrypt_block(block: bytes, rks: list[list[int]]) -> bytes:
    sb = _SBOX
    xt = _XTIME
    rk = rks[0]
    s0, s1, s2, s3 = block[0] ^ rk[0], block[1] ^ rk[1], block[2] ^ rk[2], block[3] ^ rk[3]
    s4, s5, s6, s7 = block[4] ^ rk[4], block[5] ^ rk[5], block[6] ^ rk[6], block[7] ^ rk[7]
    s8, s9, s10, s11 = block[8] ^ rk[8], block[9] ^ rk[9], block[10] ^ rk[10], block[11] ^ rk[11]
    s12, s13, s14, s15 = block[12] ^ rk[12], block[13] ^ rk[13], block[14] ^ rk[14], block[15] ^ rk[15]

    for r in range(1, 14):
        # SubBytes + ShiftRows
        t0, t1, t2, t3 = sb[s0], sb[s5], sb[s10], sb[s15]
        t4, t5, t6, t7 = sb[s4], sb[s9], sb[s14], sb[s3]
        t8, t9, t10, t11 = sb[s8], sb[s13], sb[s2], sb[s7]
        t12, t13, t14, t15 = sb[s12], sb[s1], sb[s6], sb[s11]
        rk = rks[r]
        # MixColumns + AddRoundKey
        u = t0 ^ t1 ^ t2 ^ t3
        s0 = t0 ^ u ^ xt[t0 ^ t1] ^ rk[0]
        s1 = t1 ^ u ^ xt[t1 ^ t2] ^ rk[1]
        s2 = t2 ^ u ^ xt[t2 ^ t3] ^ rk[2]
        s3 = t3 ^ u ^ xt[t3 ^ t0] ^ rk[3]

        u = t4 ^ t5 ^ t6 ^ t7
        s4 = t4 ^ u ^ xt[t4 ^ t5] ^ rk[4]
        s5 = t5 ^ u ^ xt[t5 ^ t6] ^ rk[5]
        s6 = t6 ^ u ^ xt[t6 ^ t7] ^ rk[6]
        s7 = t7 ^ u ^ xt[t7 ^ t4] ^ rk[7]

        u = t8 ^ t9 ^ t10 ^ t11
        s8 = t8 ^ u ^ xt[t8 ^ t9] ^ rk[8]
        s9 = t9 ^ u ^ xt[t9 ^ t10] ^ rk[9]
        s10 = t10 ^ u ^ xt[t10 ^ t11] ^ rk[10]
        s11 = t11 ^ u ^ xt[t11 ^ t8] ^ rk[11]

        u = t12 ^ t13 ^ t14 ^ t15
        s12 = t12 ^ u ^ xt[t12 ^ t13] ^ rk[12]
        s13 = t13 ^ u ^ xt[t13 ^ t14] ^ rk[13]
        s14 = t14 ^ u ^ xt[t14 ^ t15] ^ rk[14]
        s15 = t15 ^ u ^ xt[t15 ^ t12] ^ rk[15]

    rk = rks[14]
    return bytes(
        (
            sb[s0] ^ rk[0], sb[s5] ^ rk[1], sb[s10] ^ rk[2], sb[s15] ^ rk[3],
            sb[s4] ^ rk[4], sb[s9] ^ rk[5], sb[s14] ^ rk[6], sb[s3] ^ rk[7],
            sb[s8] ^ rk[8], sb[s13] ^ rk[9], sb[s2] ^ rk[10], sb[s7] ^ rk[11],
            sb[s12] ^ rk[12], sb[s1] ^ rk[13], sb[s6] ^ rk[14], sb[s11] ^ rk[15],
        )
    )


def aes256_ctr_crypt(key: bytes, initial_counter: bytes, data: bytes) -> bytes:
    """AES-256-CTR with 128-bit big-endian counter (uses `cryptography` if installed, else stdlib)."""
    if len(key) != 32 or len(initial_counter) != 16:
        raise PrepError("AES-256-CTR requires a 32-byte key and a 16-byte initial counter")
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore

        enc = Cipher(algorithms.AES(key), modes.CTR(initial_counter)).encryptor()
        return enc.update(data) + enc.finalize()
    except ImportError:
        pass

    rks = _aes256_expand_key(key)
    counter_val = int.from_bytes(initial_counter, "big")
    mask_128 = (1 << 128) - 1
    out = bytearray(len(data))
    mv = memoryview(data)
    for offset in range(0, len(data), 16):
        ks = _aes256_encrypt_block(counter_val.to_bytes(16, "big"), rks)
        counter_val = (counter_val + 1) & mask_128
        chunk = mv[offset : offset + 16]
        for i in range(len(chunk)):
            out[offset + i] = chunk[i] ^ ks[i]
    return bytes(out)


def pkcs7_unpad(data: bytes) -> bytes | None:
    if not data or len(data) % 16 != 0:
        return None
    pad = data[-1]
    if pad < 1 or pad > 16 or data[-pad:] != bytes([pad]) * pad:
        return None
    return data[:-pad]


def lz4_decompress_block(src: bytes, expected_size: int) -> bytes:
    """Pure-Python LZ4 raw block decompressor."""
    if expected_size <= 0 or expected_size > MAX_JSAV_BYTES:
        raise PrepError(f"Invalid LZ4 expected size: {expected_size}")
    dst = bytearray(expected_size)
    ip = 0
    op = 0
    src_len = len(src)

    while ip < src_len:
        token = src[ip]
        ip += 1
        lit_len = token >> 4
        if lit_len == 15:
            extra = 255
            while extra == 255:
                if ip >= src_len:
                    raise PrepError("Truncated LZ4 literal length")
                extra = src[ip]
                ip += 1
                lit_len += extra
        if ip + lit_len > src_len or op + lit_len > expected_size:
            raise PrepError("LZ4 literal exceeds buffer bounds")
        dst[op : op + lit_len] = src[ip : ip + lit_len]
        ip += lit_len
        op += lit_len

        if ip >= src_len:
            break
        if ip + 2 > src_len:
            raise PrepError("Truncated LZ4 match offset")
        offset = src[ip] | (src[ip + 1] << 8)
        ip += 2
        if offset == 0 or offset > op:
            raise PrepError("Invalid LZ4 match offset")

        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            extra = 255
            while extra == 255:
                if ip >= src_len:
                    raise PrepError("Truncated LZ4 match length")
                extra = src[ip]
                ip += 1
                match_len += extra
        if op + match_len > expected_size:
            raise PrepError("LZ4 match exceeds expected output size")

        pos = op - offset
        for _ in range(match_len):
            dst[op] = dst[pos]
            op += 1
            pos += 1

    return bytes(dst[:op])


# ---------------------------------------------------------------------------
# Zero-bundled-key material loader
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyMaterial:
    key: bytes
    counter: bytes
    source: str


def _parse_hex_bytes(value: str, expected_len: int, label: str) -> bytes:
    cleaned = re.sub(r"[\s:_-]+", "", value)
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise PrepError(f"Invalid hex for {label}") from exc
    if len(raw) != expected_len:
        raise PrepError(f"{label} must be {expected_len} bytes, got {len(raw)}")
    return raw


def parse_key_material_text(text: str, source: str = "<memory>") -> KeyMaterial:
    """Parse 32-byte key and 16-byte initial counter from JSON or text without executing code."""
    stripped = text.strip()
    if not stripped or len(stripped) > MAX_KEY_FILE_BYTES:
        raise PrepError("Key file is empty or exceeds size limit")

    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError:
        doc = None

    if isinstance(doc, dict):
        key_val = doc.get("key") or doc.get("save_key") or doc.get("SAVE_KEY")
        ctr_val = doc.get("counter") or doc.get("initial_counter") or doc.get("INITIAL_COUNTER") or doc.get("iv")
        if isinstance(key_val, str) and isinstance(ctr_val, str):
            return KeyMaterial(
                key=_parse_hex_bytes(key_val, 32, "key"),
                counter=_parse_hex_bytes(ctr_val, 16, "counter"),
                source=source,
            )

    py_key = re.search(r'SAVE_KEY\s*=\s*bytes\.fromhex\(\s*[\'"]([0-9a-fA-F\s]+)[\'"]\s*\)', stripped)
    py_ctr = re.search(r'INITIAL_COUNTER\s*=\s*bytes\.fromhex\(\s*[\'"]([0-9a-fA-F\s]+)[\'"]\s*\)', stripped)
    if py_key and py_ctr:
        return KeyMaterial(
            key=_parse_hex_bytes(py_key.group(1), 32, "SAVE_KEY"),
            counter=_parse_hex_bytes(py_ctr.group(1), 16, "INITIAL_COUNTER"),
            source=source,
        )

    kv_key = re.search(r"(?:^|\n)\s*(?:SAVE_KEY|key)\s*[:=]\s*['\"]?([0-9a-fA-F]{64})['\"]?", stripped, re.I)
    kv_ctr = re.search(r"(?:^|\n)\s*(?:INITIAL_COUNTER|counter|iv)\s*[:=]\s*['\"]?([0-9a-fA-F]{32})['\"]?", stripped, re.I)
    if kv_key and kv_ctr:
        return KeyMaterial(
            key=_parse_hex_bytes(kv_key.group(1), 32, "key"),
            counter=_parse_hex_bytes(kv_ctr.group(1), 16, "counter"),
            source=source,
        )

    raise PrepError("Could not find a 32-byte key and 16-byte counter in the key file")


def load_key_material(key_file: Path | None = None) -> KeyMaterial:
    target = key_file
    if target is None:
        env_path = os.environ.get("GTA6_PREP_KEY_FILE")
        if env_path:
            target = Path(env_path)
    if target is None:
        raise PrepError("No key file provided. Pass --key-file or set GTA6_PREP_KEY_FILE.")
    resolved = target.resolve()
    if not resolved.is_file():
        raise PrepError(f"Key file does not exist: {resolved}")
    if resolved.stat().st_size > MAX_KEY_FILE_BYTES:
        raise PrepError(f"Key file exceeds {MAX_KEY_FILE_BYTES} bytes: {resolved}")
    return parse_key_material_text(resolved.read_text(encoding="utf-8", errors="replace"), source=resolved.name)


# ---------------------------------------------------------------------------
# Container inspection (ASAV v1/v2, Save Game Header 296B, SLAYER1, JSAV v3)
# ---------------------------------------------------------------------------


def unwrap_slayer(data: bytes) -> bytes | None:
    if not data.startswith(b"SLAYER1\x00") or len(data) < 16:
        return None
    cursor = 12
    while cursor + 4 <= len(data):
        name_len = struct.unpack_from("<I", data, cursor)[0]
        cursor += 4 + name_len
        if cursor + 8 > len(data):
            return None
        size = struct.unpack_from("<Q", data, cursor)[0]
        cursor += 8
        if size == 0 or cursor + size > len(data):
            return None
        candidate = data[cursor : cursor + size]
        if candidate[:4] == b"ASAV":
            return candidate
        cursor += size
    return None


def decode_list_param(list_param: int, raw_float: float | None) -> dict[str, Any]:
    """Decode GTA VI's 32-bit listParam (ASAV 0x154): story7 (bits 18..24) and world7 (bits 25..31)."""
    world7 = (list_param >> 25) & 0x7F
    story7 = (list_param >> 18) & 0x7F
    valid_float = (
        round(raw_float, 2)
        if raw_float is not None and raw_float == raw_float and 0.0 <= raw_float <= 100.5
        else None
    )
    if story7 == 0x7F:
        world_pct = valid_float if valid_float is not None else round((world7 / 127.0) * 100.0, 2)
        return {
            "storyCompleted": True,
            "storyPercent": 100.0,
            "worldCompletionPercent": world_pct,
            "worldPercentIsExact": valid_float is not None,
            "progressMode": "post-story-world",
        }
    has_bits = story7 > 0 or world7 > 0
    return {
        "storyCompleted": False,
        "storyPercent": valid_float if valid_float is not None else (round((story7 / 127.0) * 100.0, 2) if has_bits else None),
        "worldCompletionPercent": round((world7 / 127.0) * 100.0, 2) if has_bits else None,
        "worldPercentIsExact": False,
        "progressMode": "story",
    }


def _asav_header_checksum(data: bytes) -> int:
    hdr = bytearray(data[:ASAV_HEADER_SIZE])
    hdr[0x160:0x164] = b"\x00\x00\x00\x00"
    return joaat_signed(hdr, ASAV_CHECKSUM_SEED)


def _sgh_chain_checksum(data: bytes) -> int:
    acc = 0
    for lo, hi in ((0x10, 0x18), (0x24, 0x124), (0x18, 0x1C), (0x1C, 0x20), (0x20, 0x24), (0x08, 0x0C)):
        acc = joaat_signed(data[lo:hi], acc)
    return acc


def parse_asav_header(data: bytes) -> dict[str, Any]:
    if len(data) < ASAV_HEADER_SIZE or data[:4] != b"ASAV":
        raise PrepError("Not an ASAV container")
    version, kind, mode, flags, hdr_size, clear_end, decoded_end = struct.unpack_from("<7I", data, 4)
    saved_at = struct.unpack_from("<Q", data, 0x20)[0]
    title = data[0x28:0x128].decode("utf-16-le", "replace").split("\x00", 1)[0].strip()
    slot_name = data[0x128:0x150].split(b"\x00", 1)[0].decode("ascii", "replace").strip()
    auto_flag, list_param, raw_pct, slot_num, stored_cksum, _, logical_end = struct.unpack_from(
        "<IIfIIII", data, 0x150
    )
    checksum_ok = hdr_size == ASAV_HEADER_SIZE and stored_cksum == _asav_header_checksum(data)
    platform = {1: "ps5", 2: "xbox-series"}.get(version, f"unknown-v{version}")
    kind_name = {1: "story", 2: "settings", 3: "profile"}.get(kind, f"kind-{kind}")
    encrypted = bool(flags & ASAV_FLAG_ENCRYPTED)

    info: dict[str, Any] = {
        "format": "asav",
        "platform": platform,
        "version": version,
        "kind": kind_name,
        "mode": mode,
        "flags": flags,
        "encrypted": encrypted,
        "slotName": slot_name or (f"SARC{slot_num:04d}" if kind == 1 else kind_name),
        "slotNumber": slot_num if kind == 1 else None,
        "isAutosave": kind == 1 and (slot_num == AUTOSAVE_SLOT or auto_flag == 0x10000),
        "title": title,
        "savedAtUnix": saved_at if saved_at > 0 else None,
        "listParam": list_param if kind == 1 else None,
        "rawHeaderPercent": round(raw_pct, 2) if kind == 1 and 0.0 <= raw_pct <= 100.5 else None,
        "fileSize": len(data),
        "logicalEnd": logical_end,
        "clearSize": clear_end - ASAV_HEADER_SIZE if clear_end > ASAV_HEADER_SIZE else None,
        "decodedSize": decoded_end - ASAV_HEADER_SIZE if decoded_end > ASAV_HEADER_SIZE else None,
        "checksumOk": checksum_ok,
    }
    if kind == 1:
        info.update(decode_list_param(list_param, raw_pct))
    return info


def parse_save_game_header(data: bytes) -> dict[str, Any]:
    if len(data) != SGH_SIZE:
        raise PrepError("Not a 296-byte Save Game Header")
    version, data_size, data_hash, stored_chain = struct.unpack_from("<4I", data, 0)
    if version not in SGH_SUPPORTED_VERSIONS:
        raise PrepError(f"Unsupported Save Game Header version: {version}")
    saved_at = struct.unpack_from("<Q", data, 0x10)[0]
    list_param, clear_end, decoded_end = struct.unpack_from("<3I", data, 0x18)
    title = data[0x24:0x124].decode("utf-16-le", "replace").split("\x00", 1)[0].strip()
    return {
        "format": "xbox-header",
        "version": version,
        "dataSize": data_size,
        "dataHash": data_hash,
        "chainOk": stored_chain == _sgh_chain_checksum(data),
        "savedAtUnix": saved_at if saved_at > 0 else None,
        "listParam": list_param,
        "clearEnd": clear_end,
        "decodedEnd": decoded_end,
        "title": title,
    }


def _unwrap_data_list(val: Any) -> list[Any]:
    if isinstance(val, list):
        return val
    if isinstance(val, dict) and isinstance(val.get("$data"), list):
        return val["$data"]
    return []


def _extract_jsav_stats(stats_obj: dict[str, Any]) -> dict[str, Any]:
    checklist: dict[str, int | float] = {}
    overall_pct: float | None = None
    story_pct: float | None = None
    money: dict[str, int | None] = {
        "sharedChecking": None,
        "luciaCash": None,
        "jasonCash": None,
        "luciaSavings": None,
        "jasonSavings": None,
    }

    root_box = stats_obj.get(STAT_ROOT_KEY)
    if not isinstance(root_box, dict):
        return {"overallPercent": None, "storyPercent": None, "checklist": {}, "money": None}
    block = root_box.get(STAT_BLOCK_KEY)
    if not isinstance(block, dict):
        return {"overallPercent": None, "storyPercent": None, "checklist": {}, "money": None}

    base_table = [int(x) & 0xFFFFFFFF for x in _unwrap_data_list(block.get(STAT_TABLE_BASE))]
    qual_table = [int(x) & 0xFFFFFFFF for x in _unwrap_data_list(block.get(STAT_TABLE_QUAL))]
    owner_table = [int(x) & 0xFFFFFFFF for x in _unwrap_data_list(block.get(STAT_TABLE_OWNER))]

    fg = block.get(STAT_GROUP_FLOAT)
    if isinstance(fg, dict):
        bases = [int(x) for x in _unwrap_data_list(fg.get(STAT_COL_BASE))]
        quals = [int(x) for x in _unwrap_data_list(fg.get(STAT_COL_QUAL))]
        owners = [int(x) for x in _unwrap_data_list(fg.get(STAT_COL_OWNER))]
        vals = [float(x) for x in _unwrap_data_list(fg.get(STAT_COL_VAL))]
        for b_idx, q_idx, o_idx, val in zip(bases, quals, owners, vals):
            if b_idx < 0 or b_idx >= len(base_table) or base_table[b_idx] != HASH_TOTAL_PROGRESS_MADE:
                continue
            o_hash = owner_table[o_idx] if 0 <= o_idx < len(owner_table) else 0
            if o_hash not in (0, HASH_OWNER_STORY000):
                continue
            q_hash = qual_table[q_idx] if 0 <= q_idx < len(qual_table) else 0
            if q_hash == 0:
                overall_pct = round(val, 2)
            elif q_hash in CHECKLIST_BY_QUAL:
                spec = CHECKLIST_BY_QUAL[q_hash]
                if spec.unit == "percent":
                    derived: int | float = round(min(val, float(spec.target)), 2)
                    if spec.key == "story":
                        story_pct = round(val, 2)
                elif spec.key == "optionaltasks":
                    derived = min(spec.target, max(0, int(round(val / 0.99))))
                else:
                    derived = min(spec.target, max(0, int(round((val / 100.0) * spec.target))))
                checklist[spec.key] = derived

    for grp_key in STAT_INT_GROUPS:
        grp = block.get(grp_key)
        if not isinstance(grp, dict):
            continue
        bases = [int(x) for x in _unwrap_data_list(grp.get(STAT_COL_BASE))]
        quals = [int(x) for x in _unwrap_data_list(grp.get(STAT_COL_QUAL))]
        owners = [int(x) for x in _unwrap_data_list(grp.get(STAT_COL_OWNER))]
        vals = _unwrap_data_list(grp.get(STAT_COL_VAL))
        for b_idx, q_idx, o_idx, raw_v in zip(bases, quals, owners, vals):
            if not isinstance(raw_v, (int, float)) or raw_v < 0:
                continue
            v_int = int(raw_v)
            b_hash = base_table[b_idx] if 0 <= b_idx < len(base_table) else 0
            q_hash = qual_table[q_idx] if 0 <= q_idx < len(qual_table) else 0
            o_hash = owner_table[o_idx] if 0 <= o_idx < len(owner_table) else 0
            spec = CHECKLIST_BY_COUNTER.get((b_hash, q_hash, o_hash))
            if spec is None and o_hash == 0:
                spec = CHECKLIST_BY_COUNTER.get((b_hash, q_hash, HASH_OWNER_STORY000))
            if spec is not None:
                checklist[spec.key] = min(spec.target, v_int)

    found_money = False
    ig = block.get(STAT_GROUP_INT64)
    if isinstance(ig, dict):
        bases = [int(x) for x in _unwrap_data_list(ig.get(STAT_COL_BASE))]
        owners = [int(x) for x in _unwrap_data_list(ig.get(STAT_COL_OWNER))]
        vals = _unwrap_data_list(ig.get(STAT_COL_VAL))
        for b_idx, o_idx, raw_v in zip(bases, owners, vals):
            if not isinstance(raw_v, (int, float)):
                continue
            b_hash = base_table[b_idx] if 0 <= b_idx < len(base_table) else 0
            val_int = int(raw_v)
            if b_hash == HASH_MONEY_POCKET and o_idx == 1:
                money["luciaCash"] = val_int
                found_money = True
            elif b_hash == HASH_MONEY_POCKET and o_idx == 2:
                money["jasonCash"] = val_int
                found_money = True
            elif b_hash == HASH_MONEY_BANK and o_idx in (1, 2):
                money["sharedChecking"] = val_int
                found_money = True
            elif b_hash == HASH_MONEY_SAVINGS and o_idx == 1:
                money["luciaSavings"] = val_int
                found_money = True
            elif b_hash == HASH_MONEY_SAVINGS and o_idx == 2:
                money["jasonSavings"] = val_int
                found_money = True

    return {
        "overallPercent": overall_pct,
        "storyPercent": story_pct,
        "checklist": checklist,
        "money": money if found_money else None,
    }


def parse_jsav_bytes(data: bytes) -> dict[str, Any]:
    """Parse a decrypted JSAV v3 payload into section metadata, SHA-256 digests, and 35-item stats."""
    if len(data) < 16 or len(data) > MAX_JSAV_BYTES or data[:4] != b"JSAV":
        raise PrepError("Not a supported decrypted JSAV payload")
    version, count_a, count_b = struct.unpack_from("<3I", data, 4)
    count = count_a + count_b
    if not (0 < count <= 4096) or 16 + 20 * count > len(data):
        raise PrepError("Invalid JSAV section table")

    sections: list[dict[str, Any]] = []
    last_end = 16 + 20 * count
    stats_summary: dict[str, Any] = {"overallPercent": None, "storyPercent": None, "checklist": {}, "money": None}

    for i in range(count):
        sec_hash, _a, _b, offset, size = struct.unpack_from("<5I", data, 16 + 20 * i)
        if offset < last_end or size == 0 or offset + size > len(data):
            raise PrepError(f"Invalid JSAV section bounds for 0x{sec_hash:08x}")
        last_end = offset + size
        raw = data[offset : offset + size]
        sec_hex = f"0x{sec_hash:08X}"
        sections.append(
            {
                "hash": sec_hex,
                "role": KNOWN_JSAV_SECTION_ROLES.get(sec_hash, "Game state section"),
                "offset": offset,
                "bytes": size,
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )
        if sec_hash == 0x0635CBD9:
            try:
                stats_obj = json.loads(raw.decode("utf-8"))
                if isinstance(stats_obj, dict):
                    stats_summary = _extract_jsav_stats(stats_obj)
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass

    return {
        "format": "jsav",
        "version": version,
        "sectionCount": count,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "overallPercent": stats_summary["overallPercent"],
        "storyPercent": stats_summary["storyPercent"],
        "checklistCount": len(stats_summary["checklist"]),
        "checklist": stats_summary["checklist"],
        "money": stats_summary["money"],
        "sections": sections,
    }


def decrypt_asav_bytes(asav_data: bytes, keys: KeyMaterial) -> tuple[dict[str, Any], bytes]:
    """Decrypt and LZ4-decompress an ASAV v1/v2 story save into validated JSAV bytes."""
    inner = unwrap_slayer(asav_data) if asav_data.startswith(b"SLAYER1\x00") else asav_data
    if inner is None:
        raise PrepError("SLAYER1 container did not hold an ASAV save")
    header = parse_asav_header(inner)
    if not header["checksumOk"]:
        raise PrepError("Refusing to decrypt ASAV with invalid header checksum")
    if not header["encrypted"]:
        raise PrepError("Container is not encrypted (flags lack 0x80)")

    logical_end = header["logicalEnd"]
    effective_end = logical_end if (ASAV_HEADER_SIZE + 16 + ASAV_TRAILER_SIZE <= logical_end <= len(inner)) else len(inner)
    ciphertext = inner[ASAV_HEADER_SIZE : effective_end - ASAV_TRAILER_SIZE]
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise PrepError("Ciphertext is not 16-byte aligned")

    decrypted_padded = aes256_ctr_crypt(keys.key, keys.counter, ciphertext)
    unpadded = pkcs7_unpad(decrypted_padded)
    if unpadded is None:
        raise PrepError("Key mismatch or invalid PKCS#7 padding")

    clear_size = header["clearSize"]
    lz4_block = unpadded[:clear_size] if (clear_size and clear_size <= len(unpadded)) else unpadded
    decoded_size = header["decodedSize"]
    if not decoded_size:
        raise PrepError("ASAV header missing decoded JSAV size")

    jsav = lz4_decompress_block(lz4_block, decoded_size)
    if jsav[:4] != b"JSAV":
        raise PrepError("Decrypted payload does not start with JSAV magic (check key material)")
    return header, jsav


def _atomic_write_bytes_no_overwrite(output: Path, payload: bytes) -> None:
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"Refusing to overwrite existing file: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".gta6-decrypt-", dir=output.parent) as tmpdir:
        staged = Path(tmpdir) / "payload.bin"
        staged.write_bytes(payload)
        if os.name == "nt":
            staged.rename(output)
        else:
            os.link(staged, output)


def inspect_path(target: Path) -> dict[str, Any]:
    """Inspect a single save file or an export directory without needing encryption keys."""
    resolved = target.resolve()
    if not resolved.exists():
        raise PrepError(f"Input path does not exist: {resolved}")

    candidates: list[Path] = []
    if resolved.is_file():
        candidates = [resolved]
    else:
        reconstructed = resolved / "reconstructed"
        scan_root = reconstructed if reconstructed.is_dir() else resolved
        for root_dir, dirnames, filenames in os.walk(scan_root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "raw_atoms", "wgs", "manifests"})
            for name in sorted(filenames):
                fp = Path(root_dir) / name
                if not fp.is_symlink():
                    candidates.append(fp)

    asav_entries: list[tuple[Path, bytes, dict[str, Any]]] = []
    header_entries: dict[Path, dict[str, Any]] = {}
    jsav_entries: list[dict[str, Any]] = []

    for fp in candidates:
        if fp.stat().st_size > MAX_JSAV_BYTES:
            continue
        raw = fp.read_bytes()
        rel = fp.name if resolved.is_file() else fp.relative_to(resolved).as_posix()
        if raw.startswith(b"SLAYER1\x00"):
            unwrapped = unwrap_slayer(raw)
            if unwrapped:
                info = parse_asav_header(unwrapped)
                info["path"] = rel
                info["wrappedSlayer"] = True
                asav_entries.append((fp, unwrapped, info))
                continue
        if len(raw) >= ASAV_HEADER_SIZE and raw[:4] == b"ASAV":
            info = parse_asav_header(raw)
            info["path"] = rel
            asav_entries.append((fp, raw, info))
        elif len(raw) == SGH_SIZE:
            try:
                hdr = parse_save_game_header(raw)
                hdr["path"] = rel
                header_entries[fp.parent] = hdr
            except PrepError:
                pass
        elif len(raw) >= 16 and raw[:4] == b"JSAV":
            parsed = parse_jsav_bytes(raw)
            parsed["path"] = rel
            jsav_entries.append(parsed)

    slots: list[dict[str, Any]] = []
    for fp, raw, info in asav_entries:
        hdr = header_entries.get(fp.parent)
        if hdr is not None:
            actual_hash = joaat_signed(raw, 0)
            info["headerChainOk"] = hdr["chainOk"]
            info["headerMatched"] = hdr["dataSize"] == len(raw) and hdr["dataHash"] == actual_hash
            info["pairedHeaderPath"] = hdr["path"]
        slots.append(info)

    story_slots = [s for s in slots if s.get("kind") == "story"]
    story_slots.sort(
        key=lambda s: (
            1 if s.get("storyCompleted") else 0,
            s.get("storyPercent") or -1.0,
            s.get("worldCompletionPercent") or -1.0,
            s.get("savedAtUnix") or 0,
        ),
        reverse=True,
    )

    return {
        "schema": "gta6-save-inspection",
        "schemaVersion": 1,
        "createdAt": utc_now(),
        "input": str(resolved),
        "storySlotCount": len(story_slots),
        "asavCount": len(slots),
        "jsavCount": len(jsav_entries),
        "bestStorySlot": story_slots[0] if story_slots else None,
        "asavSlots": slots,
        "jsavFiles": jsav_entries,
        "ok": all(s.get("checksumOk", True) and s.get("headerMatched", True) for s in slots),
    }


def decrypt_path(input_path: Path, output_path: Path, keys: KeyMaterial) -> dict[str, Any]:
    """Decrypt a single ASAV file or all encrypted ASAV story files under a directory into JSAV."""
    src = input_path.resolve()
    if not src.exists():
        raise PrepError(f"Input path does not exist: {src}")

    if src.is_file():
        out_file = validate_output_path(output_path, inputs=(src,))
        header, jsav_bytes = decrypt_asav_bytes(src.read_bytes(), keys)
        jsav_info = parse_jsav_bytes(jsav_bytes)
        _atomic_write_bytes_no_overwrite(out_file, jsav_bytes)
        return {
            "ok": True,
            "schema": "gta6-asav-decryption-report",
            "schemaVersion": 1,
            "createdAt": utc_now(),
            "keySource": keys.source,
            "decryptedCount": 1,
            "items": [
                {
                    "source": str(src),
                    "sourceSha256": sha256_file(src),
                    "output": str(out_file),
                    "outputSha256": jsav_info["sha256"],
                    "header": header,
                    "jsav": {
                        "version": jsav_info["version"],
                        "sectionCount": jsav_info["sectionCount"],
                        "bytes": jsav_info["bytes"],
                        "overallPercent": jsav_info["overallPercent"],
                        "storyPercent": jsav_info["storyPercent"],
                        "checklistCount": jsav_info["checklistCount"],
                        "money": jsav_info["money"],
                    },
                }
            ],
        }

    out_dir = validate_output_path(output_path, evidence_root=src)
    if out_dir.exists() and any(out_dir.iterdir()):
        raise PrepError(f"Output directory must be empty or not yet exist: {out_dir}")

    inspection = inspect_path(src)
    encrypted_stories = [s for s in inspection["asavSlots"] if s["kind"] == "story" and s["encrypted"]]
    if not encrypted_stories:
        raise PrepError(f"No encrypted ASAV story saves found under: {src}")

    out_dir.mkdir(parents=True, exist_ok=True)
    items: list[dict[str, Any]] = []
    for entry in encrypted_stories:
        fp = src / entry["path"]
        header, jsav_bytes = decrypt_asav_bytes(fp.read_bytes(), keys)
        jsav_info = parse_jsav_bytes(jsav_bytes)
        target_name = f"{header['slotName']}.jsav"
        dest = out_dir / target_name
        _atomic_write_bytes_no_overwrite(dest, jsav_bytes)
        items.append(
            {
                "source": entry["path"],
                "sourceSha256": sha256_file(fp),
                "output": str(dest),
                "outputSha256": jsav_info["sha256"],
                "slotName": header["slotName"],
                "title": header["title"],
                "storyCompleted": header.get("storyCompleted"),
                "storyPercent": header.get("storyPercent"),
                "worldCompletionPercent": header.get("worldCompletionPercent"),
                "sectionCount": jsav_info["sectionCount"],
                "checklistCount": jsav_info["checklistCount"],
                "money": jsav_info["money"],
            }
        )

    return {
        "ok": True,
        "schema": "gta6-asav-decryption-report",
        "schemaVersion": 1,
        "createdAt": utc_now(),
        "keySource": keys.source,
        "decryptedCount": len(items),
        "outputDir": str(out_dir),
        "items": items,
    }


def compare_jsav_files(left_path: Path, right_path: Path) -> dict[str, Any]:
    """Compare two decrypted JSAV v3 saves by section hash and 35-item completion statistics."""
    left_resolved = left_path.resolve()
    right_resolved = right_path.resolve()
    left = parse_jsav_bytes(left_resolved.read_bytes())
    right = parse_jsav_bytes(right_resolved.read_bytes())

    left_map = {s["hash"]: s for s in left["sections"]}
    right_map = {s["hash"]: s for s in right["sections"]}
    shared = sorted(left_map.keys() & right_map.keys())

    exact_sections = [h for h in shared if left_map[h]["sha256"] == right_map[h]["sha256"]]
    diff_sections = [
        {
            "hash": h,
            "role": left_map[h]["role"],
            "leftBytes": left_map[h]["bytes"],
            "rightBytes": right_map[h]["bytes"],
            "deltaBytes": right_map[h]["bytes"] - left_map[h]["bytes"],
        }
        for h in shared
        if left_map[h]["sha256"] != right_map[h]["sha256"]
    ]

    all_cl_keys = sorted(set(left["checklist"].keys()) | set(right["checklist"].keys()))
    checklist_diffs = [
        {"key": k, "left": left["checklist"].get(k), "right": right["checklist"].get(k)}
        for k in all_cl_keys
        if left["checklist"].get(k) != right["checklist"].get(k)
    ]

    return {
        "ok": True,
        "schema": "gta6-jsav-section-diff",
        "schemaVersion": 1,
        "createdAt": utc_now(),
        "left": {
            "path": str(left_resolved),
            "version": left["version"],
            "sectionCount": left["sectionCount"],
            "bytes": left["bytes"],
            "sha256": left["sha256"],
            "overallPercent": left["overallPercent"],
            "storyPercent": left["storyPercent"],
            "money": left["money"],
        },
        "right": {
            "path": str(right_resolved),
            "version": right["version"],
            "sectionCount": right["sectionCount"],
            "bytes": right["bytes"],
            "sha256": right["sha256"],
            "overallPercent": right["overallPercent"],
            "storyPercent": right["storyPercent"],
            "money": right["money"],
        },
        "exactSectionCount": len(exact_sections),
        "differentSectionCount": len(diff_sections),
        "leftOnlySections": sorted(left_map.keys() - right_map.keys()),
        "rightOnlySections": sorted(right_map.keys() - left_map.keys()),
        "differentSections": diff_sections,
        "checklistDifferences": checklist_diffs,
    }
