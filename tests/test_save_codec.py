from __future__ import annotations

import json
import struct
import tempfile
import unittest
from pathlib import Path

from gta6_prep.cli import main
from gta6_prep.core import PrepError
from gta6_prep.save_codec import (
    _aes256_encrypt_block,
    _aes256_expand_key,
    aes256_ctr_crypt,
    compare_jsav_files,
    decode_list_param,
    decrypt_asav_bytes,
    decrypt_path,
    inspect_path,
    joaat,
    joaat_signed,
    lz4_decompress_block,
    parse_jsav_bytes,
    parse_key_material_text,
)


def _make_synthetic_jsav(
    *,
    overall: float = 62.71,
    story: float = 100.0,
    weapons_pct: float = 80.0,
    vehicles_count: int = 128,
    animals_count: int = 63,
    stunts_count: int = 117,
    bank: int = 450000,
) -> bytes:
    stats_obj = {
        "$0x7a47cb05": {
            "$0x0635cbd9": {
                "$0x50983a95": [
                    joaat("totalprogressmade"),
                    joaat("moneyownednowpocket"),
                    joaat("moneyownednowbank"),
                    joaat("moneyownednowsavings"),
                    joaat("studied"),
                    joaat("uniquestuntscompleted"),
                ],
                "$0x592f1d24": [
                    0,
                    joaat("story"),
                    joaat("allgangs"),
                    joaat("weaponsdiscovered"),
                    0x2B12592F,
                    joaat("animals"),
                    joaat("totalstunts"),
                ],
                "$0xe93457ea": [0, 1, 2, joaat("story000")],
                "$0x0d49085d": {
                    "$0x92f37a48": [0, 0, 0, 0],
                    "$0x4d20ff5b": [0, 1, 2, 3],
                    "$0x46be9d78": [3, 3, 3, 3],
                    "$0x450ce2f0": [overall, story, 50.0, weapons_pct],
                },
                "$0x085ee24c": {
                    "$0x92f37a48": [4, 4, 5],
                    "$0x4d20ff5b": [4, 5, 6],
                    "$0x46be9d78": [3, 3, 3],
                    "$0x450ce2f0": [vehicles_count, animals_count, stunts_count],
                },
                "$0x97232209": {
                    "$0x92f37a48": [1, 1, 2, 3],
                    "$0x4d20ff5b": [0, 0, 0, 0],
                    "$0x46be9d78": [1, 2, 1, 1],
                    "$0x450ce2f0": [12500, 8400, bank, 120000],
                },
            }
        }
    }
    stats_raw = json.dumps(stats_obj).encode("utf-8")
    inv_raw = b'{"$0xd3f59a5e":{}}'

    count = 2
    hdr_len = 16 + 20 * count
    out = bytearray(hdr_len + len(stats_raw) + len(inv_raw))
    out[:4] = b"JSAV"
    struct.pack_into("<3I", out, 4, 3, 2, 0)
    struct.pack_into("<5I", out, 16, 0x0635CBD9, 0, 0, hdr_len, len(stats_raw))
    struct.pack_into("<5I", out, 36, 0xD3F59A5E, 0, 0, hdr_len + len(stats_raw), len(inv_raw))
    out[hdr_len : hdr_len + len(stats_raw)] = stats_raw
    out[hdr_len + len(stats_raw) :] = inv_raw
    return bytes(out)


def _lz4_literals_block(raw: bytes) -> bytes:
    rem = len(raw) - 15
    extra = bytearray()
    while rem >= 255:
        extra.append(255)
        rem -= 255
    extra.append(rem)
    return bytes([0xF0]) + bytes(extra) + raw


def _make_encrypted_asav(
    jsav: bytes,
    *,
    key: bytes,
    counter: bytes,
    title: str = "路的尽头",
    slot_name: str = "SARC0010",
    slot_num: int = 10,
    list_param: int = 0xA1FC8600,
    percent: float = 62.71,
    version: int = 2,
) -> bytes:
    lz4_block = _lz4_literals_block(jsav)
    pad_len = 16 - (len(lz4_block) % 16)
    padded = lz4_block + bytes([pad_len]) * pad_len
    ciphertext = aes256_ctr_crypt(key, counter, padded)

    hdr_size = 0x170
    total_len = hdr_size + len(ciphertext) + 32
    buf = bytearray(total_len)
    buf[:4] = b"ASAV"
    struct.pack_into(
        "<7I",
        buf,
        4,
        version,
        1,
        3,
        0x180,
        hdr_size,
        hdr_size + len(lz4_block),
        hdr_size + len(jsav),
    )
    struct.pack_into("<Q", buf, 0x20, 1796213220)
    title_bytes = title.encode("utf-16-le")[:0xFE]
    buf[0x28 : 0x28 + len(title_bytes)] = title_bytes
    slot_bytes = slot_name.encode("ascii")[:0x27]
    buf[0x128 : 0x128 + len(slot_bytes)] = slot_bytes
    struct.pack_into("<IIfI", buf, 0x150, 0x10000 if slot_num == 15 else 0, list_param, percent, slot_num)
    struct.pack_into("<I", buf, 0x168, total_len)
    cksum = joaat_signed(buf[:hdr_size], 0x4BF672ED)
    struct.pack_into("<I", buf, 0x160, cksum)
    buf[hdr_size : hdr_size + len(ciphertext)] = ciphertext
    return bytes(buf)


def _make_sgh(asav: bytes) -> bytes:
    b = bytearray(296)
    struct.pack_into("<3I", b, 0, 6, len(asav), joaat_signed(asav, 0))
    b[0x10:0x18] = asav[0x20:0x28]
    b[0x18:0x1C] = asav[0x154:0x158]
    b[0x1C:0x24] = asav[0x18:0x20]
    b[0x24:0x124] = asav[0x28:0x128]
    acc = 0
    for lo, hi in ((0x10, 0x18), (0x24, 0x124), (0x18, 0x1C), (0x1C, 0x20), (0x20, 0x24), (0x08, 0x0C)):
        acc = joaat_signed(b[lo:hi], acc)
    struct.pack_into("<I", b, 0x0C, acc)
    return bytes(b)


class SaveCodecTests(unittest.TestCase):
    def test_fips197_aes256_reference_vector(self) -> None:
        # Official NIST FIPS-197 Appendix C.3 AES-256 test vector
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        rks = _aes256_expand_key(key)
        self.assertEqual(_aes256_encrypt_block(pt, rks), expected)

    def test_decode_list_param_story_vs_post_story(self) -> None:
        pre = decode_list_param(0x99E85F00, 96.03)
        self.assertFalse(pre["storyCompleted"])
        self.assertAlmostEqual(pre["storyPercent"], 96.03, places=2)
        self.assertAlmostEqual(pre["worldCompletionPercent"], 59.84, places=1)

        post = decode_list_param(0xA1FC8600, 62.71)
        self.assertTrue(post["storyCompleted"])
        self.assertEqual(post["storyPercent"], 100.0)
        self.assertAlmostEqual(post["worldCompletionPercent"], 62.71, places=2)
        self.assertTrue(post["worldPercentIsExact"])

    def test_key_parser_lz4_and_asav_roundtrip_decryption(self) -> None:
        key_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        ctr_hex = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"

        k_json = parse_key_material_text(json.dumps({"key": key_hex, "counter": ctr_hex}), "keys.json")
        k_py = parse_key_material_text(
            f'SAVE_KEY = bytes.fromhex("{key_hex}")\nINITIAL_COUNTER = bytes.fromhex("{ctr_hex}")\n',
            "tool.py",
        )
        self.assertEqual(k_json.key, k_py.key)
        self.assertEqual(k_json.counter, k_py.counter)

        jsav = _make_synthetic_jsav()
        self.assertEqual(lz4_decompress_block(_lz4_literals_block(jsav), len(jsav)), jsav)

        asav = _make_encrypted_asav(jsav, key=k_json.key, counter=k_json.counter)
        header, decrypted = decrypt_asav_bytes(asav, k_json)
        self.assertEqual(decrypted, jsav)
        self.assertTrue(header["storyCompleted"])
        self.assertAlmostEqual(header["worldCompletionPercent"], 62.71, places=2)

        parsed = parse_jsav_bytes(decrypted)
        self.assertEqual(parsed["checklist"]["vehicles"], 128)
        self.assertEqual(parsed["checklist"]["animals"], 63)
        self.assertEqual(parsed["checklist"]["stunts"], 117)
        self.assertEqual(parsed["checklist"]["weapons"], 40)
        self.assertEqual(parsed["money"]["sharedChecking"], 450000)

        wrong = parse_key_material_text(json.dumps({"key": "ff" * 32, "counter": ctr_hex}), "bad.json")
        with self.assertRaises(PrepError):
            decrypt_asav_bytes(asav, wrong)

    def test_cli_inspect_decrypt_and_jsav_diff_with_safety_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            export_dir = root / "xbox_export"
            slot_dir = export_dir / "reconstructed" / "SARC0010"
            slot_dir.mkdir(parents=True)

            key_hex = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
            ctr_hex = "0102030405060708090a0b0c0d0e0f10"
            keys_file = root / "local_keys.json"
            keys_file.write_text(json.dumps({"key": key_hex, "counter": ctr_hex}), encoding="utf-8")

            jsav_xbox = _make_synthetic_jsav(overall=62.71, vehicles_count=128, bank=450000)
            jsav_pc = _make_synthetic_jsav(overall=63.21, vehicles_count=130, bank=460000)

            asav_xbox = _make_encrypted_asav(
                jsav_xbox,
                key=bytes.fromhex(key_hex),
                counter=bytes.fromhex(ctr_hex),
            )
            (slot_dir / "Save Game Data").write_bytes(asav_xbox)
            (slot_dir / "Save Game Header").write_bytes(_make_sgh(asav_xbox))

            # 1. inspect directory without keys
            inspect_report = root / "inspect.json"
            self.assertEqual(main(["inspect", "--input", str(export_dir), "--output", str(inspect_report)]), 0)
            insp = json.loads(inspect_report.read_text(encoding="utf-8"))
            self.assertTrue(insp["ok"])
            self.assertEqual(insp["storySlotCount"], 1)
            self.assertTrue(insp["bestStorySlot"]["headerMatched"])
            self.assertTrue(insp["bestStorySlot"]["storyCompleted"])

            # 2. refuse decrypting into input directory
            with self.assertRaises(PrepError):
                decrypt_path(export_dir, export_dir / "decrypted", parse_key_material_text(keys_file.read_text()))

            # 3. decrypt directory to external folder
            out_dir = root / "decrypted_jsav"
            decrypt_report = root / "decrypt_report.json"
            rc = main(
                [
                    "decrypt",
                    "--input",
                    str(export_dir),
                    "--output",
                    str(out_dir),
                    "--key-file",
                    str(keys_file),
                    "--report",
                    str(decrypt_report),
                ]
            )
            self.assertEqual(rc, 0)
            out_jsav = out_dir / "SARC0010.jsav"
            self.assertTrue(out_jsav.is_file())
            self.assertEqual(out_jsav.read_bytes(), jsav_xbox)

            # 4. jsav-diff between Xbox decrypted JSAV and simulated PC JSAV
            pc_jsav_path = root / "pc_slot.jsav"
            pc_jsav_path.write_bytes(jsav_pc)
            diff_out = root / "jsav_diff.json"
            rc_diff = main(
                [
                    "jsav-diff",
                    "--left",
                    str(out_jsav),
                    "--right",
                    str(pc_jsav_path),
                    "--output",
                    str(diff_out),
                ]
            )
            self.assertEqual(rc_diff, 0)
            diff = json.loads(diff_out.read_text(encoding="utf-8"))
            self.assertEqual(diff["exactSectionCount"], 1)
            self.assertEqual(diff["differentSectionCount"], 1)
            self.assertEqual(diff["differentSections"][0]["hash"], "0x0635CBD9")
            self.assertIn({"key": "vehicles", "left": 128, "right": 130}, diff["checklistDifferences"])

            # Direct helper check
            direct = inspect_path(out_jsav)
            self.assertEqual(direct["jsavCount"], 1)
            direct_diff = compare_jsav_files(out_jsav, pc_jsav_path)
            self.assertEqual(direct_diff["left"]["money"]["sharedChecking"], 450000)
            self.assertEqual(direct_diff["right"]["money"]["sharedChecking"], 460000)


if __name__ == "__main__":
    unittest.main()
