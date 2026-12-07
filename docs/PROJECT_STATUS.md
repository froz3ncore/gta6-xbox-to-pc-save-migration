# Development Status

| Capability | Status |
|---|---|
| Xbox cloud export | Demonstrated with an external exporter. |
| Xbox ASAV v2 & 296B header inspection | Implemented in `gta6_prep inspect` (keyless, verified against 16 real Xbox Series blobs). |
| ASAV v1/v2 → JSAV v3 decryption | Implemented in `gta6_prep decrypt` with user-supplied key files (zero bundled keys; stdlib AES-256-CTR + LZ4). |
| JSAV v3 section & 35-item stat diffing | Implemented in `gta6_prep jsav-diff` for future Xbox-vs-PC payload comparison. |
| Evidence inventory, verification, ZIP archive and comparison | Implemented in `gta6_prep`. Tests use synthetic data. |
| Native official PC comparison | Waiting for native manual and automatic PC saves. |
| Xbox-to-PC conversion | Design and implementation depend on the native PC comparison. |

The next milestone is to capture a native PC sample set and compare its storage layout and payload schema against a verified Xbox export. The acceptance criterion for migration is a generated save that loads in the official PC game, preserves the expected player state, and can be resaved and loaded again.

- [Evidence workflow](ARCHITECTURE.md)
- [Xbox format observations](XBOX_FORMAT.md)
- [Official PC sample checklist](OFFICIAL_PC_CHECKLIST.md)
