# Xbox Save Format Observations

These observations are from a limited set of Xbox Series story saves on build `1.0.2.1`. Treat field layouts as build-specific until verified on additional samples.

## Container

- The inspected story slots used ASAV v2. Keep the associated `Save Game Data` and `Save Game Header` together.
- The story payload inspected through external tools was JSAV v3. Two parsers produced matching results for the sample set.

| ASAV story header offset | Observed field |
|---|---|
| `0x20` | Unix timestamp in seconds. |
| `0x150` | Autosave marker. The observed automatic slot used `0x10000` and the manual slot used `0`. |
| `0x154` | Packed `u32` `listParam`: bits `18..24` store quantized main story progress (`0..127`; `127` = story 100% cleared), bits `25..31` store quantized overall 100% world completion (`0..127`). |
| `0x158` | Floating-point progress percentage: main story completion before ending (`story7 < 127`), switching to exact overall 100% world completion once main story is cleared (`story7 == 127`). |
| `0x15C` | Slot number (`0..14` manual slots, `15` autosave). |
| `0x160` | Signed-byte Jenkins one-at-a-time checksum over `0x000..0x170` with `0x160..0x164` zeroed (seed `0x4BF672ED`). |
| `0x168` | Logical file end, including the 32-byte integrity trailer. |

Companion Xbox `Save Game Header` blobs are 296 bytes with `version = 6` at `0x00`, `Save Game Data` byte size at `0x04`, full-file signed JOAAT hash at `0x08`, and chained header checksum at `0x0C`.

The inspected JSAV payloads contained 82 chunks. Observed chunk IDs include player statistics (`0x0635CBD9`, holding all 35 100%-completion lines and integer counters), inventory (`0xD3F59A5E`), and the completion list (`0x5299E475`).

## Format comparison

For each new Xbox or official PC build, record the container and payload versions, the outer layout, the chunk IDs and the fields used to compare story state. Validate manual and automatic slots independently. Similar filenames or chunk IDs are useful observations and still require format and in-game validation.

[External tools](TOOLS.md) · [Official PC sample checklist](OFFICIAL_PC_CHECKLIST.md)
