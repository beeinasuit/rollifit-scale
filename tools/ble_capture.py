#!/usr/bin/env python3
"""
BLE reverse-engineering helper for the RolliBot Rollifit F8 scale.

Subcommands
  find   [--seconds N]                 Scan; flag devices that show up only after you step on.
  watch  --id ID [--label 72.4kg]      Log every advertisement change from one device.
  gatt   --id ID [--label 72.4kg]      Connect, dump GATT table, subscribe to all notify/indicate
                                       characteristics, log every notification.
  analyze FILE.jsonl --kg 72.4 [...]   Search logged payloads for byte offsets/encodings that
                                       match known weights.

On macOS, device IDs are CoreBluetooth UUIDs (not MAC addresses). Use the ID printed by `find`.
All raw data goes to ./captures/*.jsonl so we can decode it offline.
"""
import argparse
import asyncio
import json
import os
import sys
import time
from datetime import datetime

from bleak import BleakClient, BleakScanner

CAP_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captures")
os.makedirs(CAP_DIR, exist_ok=True)

SCALE_HINTS = ("scale", "rolli", "fit", "f8", "qn", "chipsea", "okok", "icomon", "yolanda",
               "body", "fat", "weight", "senssun", "health", "ble", "cs")


def ts():
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


def hx(b: bytes) -> str:
    return b.hex(" ")


class Log:
    def __init__(self, kind, label=None):
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        tag = f"-{label.replace(' ', '_')}" if label else ""
        self.path = os.path.join(CAP_DIR, f"{kind}-{stamp}{tag}.jsonl")
        self.f = open(self.path, "a")
        self.label = label

    def write(self, **rec):
        rec.setdefault("t", time.time())
        if self.label:
            rec.setdefault("label", self.label)
        self.f.write(json.dumps(rec) + "\n")
        self.f.flush()


def adv_record(dev, adv):
    return {
        "id": dev.address,
        "name": dev.name or adv.local_name,
        "rssi": adv.rssi,
        "mfr": {str(k): v.hex() for k, v in (adv.manufacturer_data or {}).items()},
        "svc_data": {k: v.hex() for k, v in (adv.service_data or {}).items()},
        "uuids": list(adv.service_uuids or []),
        "tx": adv.tx_power,
    }


def fmt_adv(r):
    parts = [f"{r['id']}", f"rssi={r['rssi']}", f"name={r['name']!r}"]
    for k, v in r["mfr"].items():
        parts.append(f"mfr[0x{int(k):04x}]={bytes.fromhex(v).hex(' ')}")
    for k, v in r["svc_data"].items():
        parts.append(f"svc[{k[4:8]}]={bytes.fromhex(v).hex(' ')}")
    if r["uuids"]:
        parts.append("uuids=" + ",".join(u[4:8] if u.endswith("-0000-1000-8000-00805f9b34fb") else u
                                          for u in r["uuids"]))
    return "  ".join(parts)


def looks_like_scale(r):
    n = (r["name"] or "").lower()
    if any(h in n for h in SCALE_HINTS):
        return True
    short = {u[4:8].lower() for u in r["uuids"]}
    return bool(short & {"ffe0", "fff0", "ffb0", "181b", "181d", "fee7", "ffa0"})


# ---------------------------------------------------------------- find
async def cmd_find(args):
    log = Log("find")
    baseline_s = args.baseline
    print(f"[{ts()}] Phase 1 ({baseline_s}s): STAY OFF the scale. Recording background devices…")
    seen_before = set()
    seen_after = {}
    phase = {"n": 1}

    def cb(dev, adv):
        r = adv_record(dev, adv)
        r["phase"] = phase["n"]
        log.write(kind="adv", **r)
        if phase["n"] == 1:
            seen_before.add(dev.address)
        else:
            new = dev.address not in seen_before
            prev = seen_after.get(dev.address)
            changed = prev is None or prev["mfr"] != r["mfr"] or prev["svc_data"] != r["svc_data"]
            seen_after[dev.address] = r
            if changed and (new or looks_like_scale(r)):
                flag = "NEW " if new else "    "
                flag += "SCALE? " if looks_like_scale(r) else ""
                print(f"[{ts()}] {flag}{fmt_adv(r)}")

    async with BleakScanner(cb):
        await asyncio.sleep(baseline_s)
        phase["n"] = 2
        print(f"\n[{ts()}] >>> STEP ON THE SCALE NOW. Listening {args.seconds}s… <<<\n")
        await asyncio.sleep(args.seconds)

    print(f"\n[{ts()}] Devices that appeared only after you stepped on:")
    for addr, r in seen_after.items():
        if addr not in seen_before:
            print("  " + fmt_adv(r))
    print(f"\nRaw log: {log.path}")


# ---------------------------------------------------------------- watch
async def cmd_watch(args):
    log = Log("watch", args.label)
    last = {}
    print(f"[{ts()}] Watching adverts from {args.id} for {args.seconds}s (label={args.label})")

    def cb(dev, adv):
        if dev.address.lower() != args.id.lower():
            return
        r = adv_record(dev, adv)
        key = (json.dumps(r["mfr"]), json.dumps(r["svc_data"]), r["name"])
        if key != last.get("k"):
            last["k"] = key
            log.write(kind="adv", **r)
            print(f"[{ts()}] {fmt_adv(r)}")

    async with BleakScanner(cb):
        await asyncio.sleep(args.seconds)
    print(f"Raw log: {log.path}")


# ---------------------------------------------------------------- gatt
async def cmd_gatt(args):
    log = Log("gatt", args.label)
    print(f"[{ts()}] Waiting for {args.id} to advertise (step on the scale)…")
    dev = await BleakScanner.find_device_by_address(args.id, timeout=args.wait)
    if not dev:
        sys.exit("Device not seen. Step on the scale to wake it and retry.")
    print(f"[{ts()}] Found {dev.name!r}, connecting…")

    def on_disconnect(_):
        print(f"[{ts()}] disconnected")

    async with BleakClient(dev, disconnected_callback=on_disconnect) as client:
        print(f"[{ts()}] Connected. MTU={client.mtu_size}\n")
        subs = []
        for svc in client.services:
            print(f"SERVICE {svc.uuid}  {svc.description}")
            log.write(kind="service", uuid=svc.uuid, desc=svc.description)
            for ch in svc.characteristics:
                props = ",".join(ch.properties)
                line = f"  CHAR {ch.uuid}  [{props}]  handle={ch.handle}  {ch.description}"
                rec = dict(kind="char", svc=svc.uuid, uuid=ch.uuid, props=ch.properties, handle=ch.handle)
                if "read" in ch.properties:
                    try:
                        v = await client.read_gatt_char(ch)
                        line += f"\n      value={hx(v)}  ascii={v.decode('latin1')!r}"
                        rec["value"] = v.hex()
                    except Exception as e:
                        line += f"\n      read error: {e}"
                print(line)
                log.write(**rec)
                for d in ch.descriptors:
                    print(f"      DESC {d.uuid} handle={d.handle}")
                if {"notify", "indicate"} & set(ch.properties):
                    subs.append(ch)

        def make_cb(ch):
            def cb(_, data: bytearray):
                b = bytes(data)
                log.write(kind="notify", char=ch.uuid, data=b.hex())
                print(f"[{ts()}] NOTIFY {ch.uuid[4:8]}  {hx(b)}")
            return cb

        print()
        for ch in subs:
            try:
                await client.start_notify(ch, make_cb(ch))
                print(f"[{ts()}] subscribed {ch.uuid}")
            except Exception as e:
                print(f"[{ts()}] subscribe failed {ch.uuid}: {e}")

        if args.write:
            char_uuid, payload = args.write.split("=", 1)
            await client.write_gatt_char(char_uuid, bytes.fromhex(payload), response=False)
            print(f"[{ts()}] wrote {payload} to {char_uuid}")
            log.write(kind="write", char=char_uuid, data=payload)

        print(f"\n[{ts()}] Logging notifications for {args.seconds}s — stand still until it locks…\n")
        try:
            await asyncio.sleep(args.seconds)
        except asyncio.CancelledError:
            pass
    print(f"Raw log: {log.path}")


# ---------------------------------------------------------------- analyze
def candidates(b: bytes, kg: float):
    """Yield (offset, encoding, value) for 16/24-bit ints that decode to ~kg."""
    out = []
    divs = (10, 20, 100, 200, 1000)
    for i in range(len(b) - 1):
        for endian in ("big", "little"):
            for width in (2, 3):
                if i + width > len(b):
                    continue
                v = int.from_bytes(b[i:i + width], endian)
                for d in divs:
                    for unit, factor in (("kg", 1), ("lb", 0.45359237), ("jin", 0.5)):
                        val = v / d * factor
                        if abs(val - kg) <= 0.15:
                            out.append((i, f"u{width*8}{endian[0]}e/{d} {unit}", round(v / d, 3)))
    return out


def cmd_analyze(args):
    recs = []
    for path in args.files:
        with open(path) as f:
            recs += [json.loads(l) for l in f if l.strip()]
    kgs = args.kg
    payloads = []
    for r in recs:
        if r.get("kind") == "notify":
            payloads.append((f"notify {r['char'][4:8]}", bytes.fromhex(r["data"]), r.get("label")))
        elif r.get("kind") == "adv":
            for k, v in r.get("mfr", {}).items():
                payloads.append((f"mfr 0x{int(k):04x}", bytes.fromhex(v), r.get("label")))
            for k, v in r.get("svc_data", {}).items():
                payloads.append((f"svc {k[4:8]}", bytes.fromhex(v), r.get("label")))
    hits = {}
    for src, b, label in payloads:
        for kg in kgs:
            for off, enc, val in candidates(b, kg):
                hits.setdefault((src, len(b), off, enc), set()).add(kg)
    ranked = sorted(hits.items(), key=lambda kv: -len(kv[1]))
    print(f"{len(payloads)} payloads scanned for weights {kgs}\n")
    for (src, ln, off, enc), matched in ranked[:30]:
        print(f"  {src:14} len={ln:<3} offset={off:<3} {enc:22} matches {sorted(matched)}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="cmd", required=True)
    f = sp.add_parser("find"); f.add_argument("--baseline", type=int, default=12); f.add_argument("--seconds", type=int, default=40)
    w = sp.add_parser("watch"); w.add_argument("--id", required=True); w.add_argument("--label"); w.add_argument("--seconds", type=int, default=40)
    g = sp.add_parser("gatt"); g.add_argument("--id", required=True); g.add_argument("--label")
    g.add_argument("--seconds", type=int, default=40); g.add_argument("--wait", type=float, default=30)
    g.add_argument("--write", help="CHAR_UUID=hexpayload, sent after subscribing")
    a = sp.add_parser("analyze"); a.add_argument("files", nargs="+"); a.add_argument("--kg", type=float, nargs="+", required=True)
    args = p.parse_args()
    if args.cmd == "analyze":
        cmd_analyze(args)
    else:
        asyncio.run({"find": cmd_find, "watch": cmd_watch, "gatt": cmd_gatt}[args.cmd](args))


if __name__ == "__main__":
    main()
