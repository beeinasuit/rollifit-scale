# RolliBot Rollifit F8 — BLE protocol (reverse-engineered 2026-11-28)

Device: advertises as **`Rollifit F8`**, service UUIDs `fff0`, `1812`.
Device Information: model `BH20WP`, firmware `V1.1`, serial `1500`. Battery service `180f` present.

The same 11-byte **frame** is delivered two ways:

1. **Advertisement** – manufacturer data, company ID `0x0000`, 17 bytes:
   `[6-byte MAC, reversed] + frame` (e.g. `4c 24 98 95 c1 a1 | cf …`).
   When idle the frame part is all zeros.
2. **GATT** – service `fff0`, characteristic **`fff4` (notify)**. Frames are streamed and
   can be split/concatenated across notifications, so re-sync on `0xCF` + checksum.
   `fff1` (write) exists; no write is needed to start the data.

## Frame (11 bytes)

| Byte | Meaning |
|------|---------|
| 0    | `0xCF` header |
| 1–2  | **Impedance**, uint16 little-endian, ×0.1 Ω (0 until measured) |
| 3–4  | **Weight**, uint16 little-endian, ×0.01 kg |
| 5–7  | Unknown (0 while measuring; varied on final frames: `00 03 02`, `dc d6 7b`) |
| 8    | `0x01` in all captures (likely display unit/decimals) |
| 9    | **Status**: `0x01` measuring, `0x00` final/locked |
| 10   | Checksum = XOR of bytes 0–9 |

## Verified samples

| Frame | Weight | Impedance | Scale display |
|-------|--------|-----------|---------------|
| `cf 0a 0f 9a 33 00 03 02 01 00 63` | 132.10 kg | 385.0 Ω | 291.2 lb ✔ |
| `cf f6 0e c2 33 dc d6 7b 01 00 b6` | 132.50 kg | 383.0 Ω | 292.1 lb |
| `cf 00 00 c2 33 00 00 00 01 01 3e` | 132.50 kg (measuring) | — | |

Sequence per weigh-in: a stream of measuring frames (status `01`, impedance 0) while the weight
settles → ~8 s pause while it measures impedance → one final frame (status `00`) with impedance.
Raw captures are in `captures/*.jsonl`.
