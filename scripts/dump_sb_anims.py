#!/usr/bin/env python3
"""Fast exact SpringBoard animation extractor using ipsw dyld extract + otool -tvV (runs in seconds!)."""

import json
import os
import re
import struct
import subprocess
import sys

DSC = sys.argv[1]
OUT_DIR = sys.argv[2]
LABEL = sys.argv[3]

os.makedirs(OUT_DIR, exist_ok=True)
EXT_DIR = "/tmp/sb_ext"
os.makedirs(EXT_DIR, exist_ok=True)

TARGET_CLASSES = [
    "SBAppSwitcherSettings",
    "SBFluidSwitcherAnimationSettings",
    "SBHIconAnimationRootSettings",
    "SBHCrossfadeAppLaunchSettings",
    "SBHCrossfadeAppSuspendSettings",
    "SBHCrossfadeAcceleratedAppSuspendSettings",
    "SBHCrossfadeAppTransitionSettings",
    "SBHCrossfadeZoomSettings",
    "SBHScaleZoomSettings",
    "SBHCenterAppLaunchSettings",
    "SBHCenterAppZoomSettings",
    "SBHCenterZoomSettings",
    "SBFFluidBehaviorSettings",
    "SBFAnimationSettings",
    "SBFullScreenToHomeIconZoomSwitcherModifier",
    "SBHomeToFullScreenCenterZoomSwitcherModifier",
    "SBFullScreenToHomeCenterZoomDownSwitcherModifier",
    "SBFullScreenToHomeSlideOverSwitcherModifier",
    "SBHomeGestureToZoomDownSwitcherModifier",
    "SBHomeScreenZoomSwitcherModifier",
    "SBGestureInitiatedIconZoomAnimationAttributesSwitcherModifier",
    "SBFluidSwitcherIconOverlayView",
    "SBAppSwitcherPageView",
    "SBHomeScreenBackdropView",
    "SBViewMorphAnimator",
    "SBAppSwitcherDomain",
    "SBHHomeScreenDomain",
]

DISASS_SETTINGS_CLASSES = {
    "SBAppSwitcherSettings",
    "SBFluidSwitcherAnimationSettings",
    "SBHIconAnimationRootSettings",
    "SBHCrossfadeAppLaunchSettings",
    "SBHCrossfadeAppSuspendSettings",
    "SBHCrossfadeAcceleratedAppSuspendSettings",
    "SBHCrossfadeAppTransitionSettings",
    "SBHCrossfadeZoomSettings",
    "SBHScaleZoomSettings",
    "SBHCenterAppLaunchSettings",
    "SBHCenterAppZoomSettings",
    "SBHCenterZoomSettings",
    "SBFFluidBehaviorSettings",
}

DISASS_MODIFIER_CLASSES = {
    "SBFullScreenToHomeIconZoomSwitcherModifier",
    "SBHomeToFullScreenCenterZoomSwitcherModifier",
    "SBFullScreenToHomeCenterZoomDownSwitcherModifier",
    "SBHomeGestureToZoomDownSwitcherModifier",
    "SBHomeScreenZoomSwitcherModifier",
    "SBGestureInitiatedIconZoomAnimationAttributesSwitcherModifier",
}

SETTINGS_METHOD_RE = re.compile(
    r"(DefaultValues|defaultValues|genie|Genie|zoomUp|iconZoomDown|centerZoom|"
    r"backdropBlur|wallpaperScale|cornerRadius|glass|Glass)",
    re.IGNORECASE,
)

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

def run(cmd, timeout=300):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", timeout=timeout)
    return p.returncode, ANSI_RE.sub("", p.stdout), ANSI_RE.sub("", p.stderr)

def write_file(name, content):
    path = os.path.join(OUT_DIR, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"[WROTE] {name} ({len(content)} chars)", flush=True)

def find_springboard_images():
    rc, out, err = run(["ipsw", "dyld", "info", "--dylibs", "--json", DSC])
    lines = []
    if rc == 0:
        try:
            data = json.loads(out)
            dylibs = data.get("dylibs") or []
            lines = [d.get("name", "") if isinstance(d, dict) else str(d) for d in dylibs]
        except Exception as e:
            print(f"[WARN] json parse failed ({e})", flush=True)
    if not lines:
        rc, out, err = run(["ipsw", "dyld", "info", "--dylibs", DSC])
        lines = out.splitlines()

    matched = []
    for raw in lines:
        s = raw.strip()
        for tok in s.split():
            if tok.startswith("/System/"):
                s = tok
                break
        if s.endswith((
            "/SpringBoard.framework/SpringBoard",
            "/SpringBoard.app/SpringBoard",
            "/SpringBoardHome.framework/SpringBoardHome",
            "/SpringBoardFoundation.framework/SpringBoardFoundation",
        )) and s not in matched:
            matched.append(s)
    write_file("matched_images.txt", "\n".join(matched) + "\n")
    return matched

def extract_macho(image_path):
    cmd = ["ipsw", "dyld", "extract", DSC, image_path, "--output", EXT_DIR, "--objc", "--slide"]
    rc, out, err = run(cmd, timeout=300)
    print(f"[EXTRACT] {image_path} rc={rc} {err.strip()[:200]}", flush=True)
    base = os.path.basename(image_path)
    for root, _, files in os.walk(EXT_DIR):
        if base in files:
            p = os.path.join(root, base)
            print(f"[EXTRACTED] {p} ({os.path.getsize(p)} bytes)", flush=True)
            return p
    return None

def load_nm_symbols(macho_path):
    rc, out, err = run(["nm", "-n", macho_path], timeout=120)
    if rc != 0:
        print(f"[WARN] nm failed: {err[:200]}", flush=True)
        return {}, []
    parsed = []
    for line in out.splitlines():
        m = re.match(r"^([0-9a-fA-F]{8,16})\s+[A-Za-z]\s+(.+)$", line.strip())
        if not m:
            continue
        addr = int(m.group(1), 16)
        name = m.group(2).strip()
        if name.startswith(("_[", "_-", "_+")):
            name = name[1:]
        parsed.append((addr, name))
    sym_map = {}
    for i, (addr, name) in enumerate(parsed):
        nxt = parsed[i + 1][0] if i + 1 < len(parsed) else addr + 0x2000
        sz = max(4, min(nxt - addr, 0x6000))
        if name.startswith(("-[", "+[")):
            sym_map[name] = (addr, sz)
    print(f"[NM] {os.path.basename(macho_path)}: {len(parsed)} total, {len(sym_map)} objc methods", flush=True)
    return sym_map, parsed

def parse_macho_segments(macho_path):
    rc, out, _ = run(["otool", "-l", macho_path], timeout=60)
    segs = []
    cur = {}
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("cmd LC_SEGMENT_64"):
            if cur.get("vmsize"):
                segs.append(cur)
            cur = {}
        elif s.startswith("vmaddr "):
            cur["vmaddr"] = int(s.split()[1], 16)
        elif s.startswith("vmsize "):
            cur["vmsize"] = int(s.split()[1], 16)
        elif s.startswith("fileoff "):
            cur["fileoff"] = int(s.split()[1], 10)
        elif s.startswith("filesize "):
            cur["filesize"] = int(s.split()[1], 10)
    if cur.get("vmsize"):
        segs.append(cur)
    return segs

def read_double(blob, segs, vaddr):
    for seg in segs:
        va = seg.get("vmaddr", 0)
        fs = seg.get("filesize", 0)
        if va <= vaddr and vaddr + 8 <= va + fs:
            off = seg["fileoff"] + (vaddr - va)
            bs = blob[off:off + 8]
            return struct.unpack("<d", bs)[0], struct.unpack("<Q", bs)[0]
    return None

def read_cstr(blob, segs, vaddr, max_len=128):
    for seg in segs:
        va = seg.get("vmaddr", 0)
        fs = seg.get("filesize", 0)
        if va <= vaddr < va + fs:
            off = seg["fileoff"] + (vaddr - va)
            end = blob.find(b"\x00", off, min(len(blob), off + max_len))
            if end > off:
                try:
                    return blob[off:end].decode("ascii")
                except Exception:
                    return None
    return None

def disass_range_otool(macho_path, start_addr, end_addr, sym_by_addr, blob, segs):
    """Instant disassembly of a single method using otool -tvV --start-address/--stop-address (fallback to objdump)."""
    # Try llvm-objdump first (much faster for narrow address ranges if available)
    rc, out, _ = run([
        "xcrun", "llvm-objdump", "--disassemble",
        f"--start-address=0x{start_addr:x}",
        f"--stop-address=0x{end_addr:x}",
        "--no-show-raw-insn",
        macho_path,
    ], timeout=60)
    if rc != 0 or not out.strip():
        rc, out, err = run([
            "otool", "-tvV", "-p", f"0x{start_addr:x}", macho_path,
        ], timeout=60)
        if rc != 0:
            return f"/* disass failed rc={rc}: {err.strip()} */\n"
        out = "\n".join(out.splitlines()[:400])

    # Annotate bl targets, adrp+ldr float literals, and adrp+add cstring literals!
    pages = {}
    annotated = []
    for ln in out.splitlines():
        s = ln.strip()
        extra = ""
        m_adrp = re.search(r"\badrp\s+(x\d+),\s*(0x[0-9a-fA-F]+|\d+)", s)
        if m_adrp:
            val = int(m_adrp.group(2), 16) if m_adrp.group(2).startswith("0x") else int(m_adrp.group(2), 10)
            pages[m_adrp.group(1)] = val
        else:
            m_ldr = re.search(r"\bldr\s+(d\d+),\s*\[(x\d+),\s*#(0x[0-9a-fA-F]+|\d+)\]", s)
            if m_ldr and m_ldr.group(2) in pages:
                off = int(m_ldr.group(3), 16) if m_ldr.group(3).startswith("0x") else int(m_ldr.group(3), 10)
                t = pages[m_ldr.group(2)] + off
                res = read_double(blob, segs, t)
                if res:
                    extra = f"  ; double={res[0]:.8g} (0x{res[1]:016x})"
            m_add = re.search(r"\badd\s+(x\d+),\s*(x\d+),\s*#(0x[0-9a-fA-F]+|\d+)", s)
            if m_add and m_add.group(2) in pages:
                off = int(m_add.group(3), 16) if m_add.group(3).startswith("0x") else int(m_add.group(3), 10)
                t = pages[m_add.group(2)] + off
                pages[m_add.group(1)] = t
                cs = read_cstr(blob, segs, t)
                if cs and len(cs) >= 2 and all(32 <= ord(c) < 127 for c in cs):
                    extra = f'  ; cstr="{cs}"'
            m_ldr_x = re.search(r"\bldr\s+(x\d+),\s*\[(x\d+),\s*#(0x[0-9a-fA-F]+|\d+)\]", s)
            if m_ldr_x and m_ldr_x.group(2) in pages:
                off = int(m_ldr_x.group(3), 16) if m_ldr_x.group(3).startswith("0x") else int(m_ldr_x.group(3), 10)
                t = pages[m_ldr_x.group(2)] + off
                if t in sym_by_addr:
                    extra = f"  ; sym={sym_by_addr[t]}"
            m_bl = re.search(r"\b(?:bl|b)\s+0x([0-9a-fA-F]+)", s)
            if m_bl:
                tgt = int(m_bl.group(1), 16)
                if tgt in sym_by_addr:
                    extra = f"  ; -> {sym_by_addr[tgt]}"
        annotated.append(ln + extra)
    return "\n".join(annotated)

def scan_strings(macho_path, tag):
    rc, out, _ = run(["strings", "-n", "4", macho_path], timeout=120)
    if rc != 0:
        return
    pat = re.compile(
        r"(genie|GlassHighlight|glassHighlight|Solarium|cornerRadiusTo|"
        r"RoundCornersDuringSwipeUp|morphWithZoom|wallpaperScaleInApplication|"
        r"homeScreenBlurInApplication|homeScreenCenterZoomInitialBlur|"
        r"HomeScreenIconZoom|IconZoomDown|os_feature)",
        re.IGNORECASE,
    )
    hits = sorted(set(ln for ln in out.splitlines() if pat.search(ln)))
    write_file(f"strings_{tag}.txt", "\n".join(hits[:1000]) + "\n")

def class_dump_one(image_path, cls_name):
    rc, out, _ = run(["ipsw", "class-dump", DSC, image_path, "--class", f"^{re.escape(cls_name)}$"], timeout=120)
    if rc == 0 and f"@interface {cls_name}" in out:
        return out
    return ""

def class_dump_interesting(image_path, tag):
    rc, out, err = run(["ipsw", "class-dump", DSC, image_path, "--class", ".*(Zoom|Genie|Glass|Solarium|Crossfade|SwitcherAnim|IconAnim).*"], timeout=180)
    if rc != 0:
        write_file(f"classes_matching_{tag}.txt", f"/* rc={rc}: {err} */\n")
        return
    kept = [ln for ln in out.splitlines() if ln.startswith("@interface ") or "genie" in ln.lower() or "glasshighlight" in ln.lower() or "setdefaultvalues" in ln.lower()]
    write_file(f"classes_matching_{tag}.txt", "\n".join(kept) + "\n")

def main():
    print(f"[INFO] FAST extraction for {LABEL} on {DSC}", flush=True)
    images = find_springboard_images()
    print(f"[INFO] Matched images: {images}", flush=True)

    all_headers = []
    disass_chunks = []
    defaults_summary = []
    all_genie_methods = []
    found_classes = {}

    for img in images:
        tag = os.path.basename(img)
        macho = extract_macho(img)
        if not macho:
            continue
        scan_strings(macho, tag)
        sym_map, all_syms = load_nm_symbols(macho)
        sym_by_addr = {a: n for a, n in all_syms}
        segs = parse_macho_segments(macho)
        with open(macho, "rb") as f:
            blob = f.read()

        for addr, name in all_syms:
            lo = name.lower()
            if any(k in lo for k in ["genie", "glasshighlight", "shouldroundcornersduringswipeup", "morphwithzoom", "cornerradiiforindex", "homescreenbackdropblur", "wallpaperscale", "iconzoomdown"]):
                all_genie_methods.append(f"{tag}: 0x{addr:x} {name}")

        class_dump_interesting(img, tag)
        for cls in TARGET_CLASSES:
            if cls in found_classes:
                continue
            hdr = class_dump_one(img, cls)
            if hdr:
                found_classes[cls] = tag
                all_headers.append(f"\n// ===== {cls} (from {img}) =====\n{hdr}")
                print(f"[CLASS] {cls} -> {tag}", flush=True)

        # Also dump any feature-flag/genie methods in SpringBoard!
        count_this_img = 0
        for sym, (addr, sz) in sorted(sym_map.items()):
            m = re.match(r"^[+-]\[([^\s]+)\s+([^\]]+)\]$", sym)
            if not m:
                continue
            cls_name, sel_name = m.group(1), m.group(2)
            want = False
            if cls_name in DISASS_SETTINGS_CLASSES and SETTINGS_METHOD_RE.search(sel_name):
                want = True
            elif cls_name in DISASS_MODIFIER_CLASSES:
                want = True
            elif any(k in sel_name.lower() for k in ["genie", "glasshighlight", "shouldroundcornersduringswipeup"]):
                if cls_name.startswith(("SBFluidSwitcher", "SBAppSwitcher", "SBFullScreen", "SBHome", "SBH")):
                    want = True
            if not want:
                continue
            print(f"[DISASS] {sym} @ 0x{addr:x} (sz=0x{sz:x})", flush=True)
            dtext = disass_range_otool(macho, addr, addr + sz, sym_by_addr, blob, segs)
            disass_chunks.append(f"\n\n########## {sym} (img={tag}, addr=0x{addr:x}, sz=0x{sz:x}) ##########\n{dtext}")
            count_this_img += 1
            if "DefaultValues" in sel_name or "defaultValues" in sel_name or "genie" in sel_name.lower() or cls_name == "SBFullScreenToHomeIconZoomSwitcherModifier":
                interesting = [ln.strip() for ln in dtext.splitlines() if any(k in ln for k in ["; double=", "; cstr=", "; -> ", "fmov", "genie", "Genie", "Glass", "glass", "os_feature", "feature_enabled"])]
                if interesting:
                    defaults_summary.append(f"\n=== {sym} ({tag} @ 0x{addr:x}) ===\n" + "\n".join("  " + x for x in interesting))
        print(f"[INFO] {tag}: disassembled {count_this_img} methods instantaneously", flush=True)

    write_file("headers_target.txt", "\n".join(all_headers))
    write_file("genie_glass_methods.txt", "\n".join(all_genie_methods) + "\n")
    write_file("disass_targets.txt", "\n".join(disass_chunks))
    write_file("defaults_summary.txt", "\n".join(defaults_summary))
    write_file("summary.json", json.dumps({
        "label": LABEL,
        "images": images,
        "found_classes": sorted(found_classes.keys()),
        "missing_classes": [c for c in TARGET_CLASSES if c not in found_classes],
        "disass_methods_count": len(disass_chunks),
        "genie_glass_methods_count": len(all_genie_methods),
    }, indent=2) + "\n")
    print(f"[DONE] {LABEL}: {len(found_classes)} classes, {len(disass_chunks)} methods, {len(all_genie_methods)} hits", flush=True)

if __name__ == "__main__":
    main()
