"""Target inspection and catalog; never executes the target itself."""
import os
import json
import math
import shutil
import hashlib
import subprocess
from pathlib import Path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
BIN_SYSTRAP = PROJECT_ROOT / "bin" / "systrap"
g_engine_caps_cache = None
g_inspect_cache = {}

def get_engine_caps():
    """Queries bin/systrap --caps-json (NASM CPUID + kernel capabilities), cached."""
    global g_engine_caps_cache
    if g_engine_caps_cache is not None:
        return g_engine_caps_cache
    try:
        res = subprocess.run(
            [str(BIN_SYSTRAP), "--caps-json"],
            capture_output=True, text=True, timeout=3, cwd=str(PROJECT_ROOT)
        )
        if res.returncode == 0 and res.stdout.strip():
            g_engine_caps_cache = json.loads(res.stdout.strip())
            g_engine_caps_cache["bwrap_available"] = bool(shutil.which("bwrap"))
            return g_engine_caps_cache
    except Exception as e:
        print(f"[-] Error probing engine caps: {e}")
    return {"available": False, "error": "Engine capability probe failed", "bwrap_available": bool(shutil.which("bwrap"))}

def run_rust_audit(target_path):
    """Runs memory-safe Rust + AVX2 pre-flight audit via bin/systrap --inspect-json."""
    try:
        res = subprocess.run(
            [str(BIN_SYSTRAP), "--inspect-json", str(target_path)],
            capture_output=True, text=True, timeout=4, cwd=str(PROJECT_ROOT)
        )
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout.strip())
    except Exception:
        pass
    return None

# Dynamic Inspection & Catalog Engine

def calculate_file_entropy(filepath):
    """Calculates Shannon entropy of file on disk."""
    try:
        with open(filepath, 'rb') as f:
            data = f.read(65536)  # Sample first 64KB
        if not data:
            return 0.0
        entropy = 0
        length = len(data)
        counts = {}
        for b in data:
            counts[b] = counts.get(b, 0) + 1
        for count in counts.values():
            p = count / length
            entropy -= p * math.log2(p)
        return round(entropy, 2)
    except Exception:
        return 0.0


def inspect_binary(p):
    """Pure dynamic inspection of ANY binary or script on the system (mtime/size cached)."""
    path = Path(p).resolve()
    if not path.is_file():
        return None
    try:
        st = path.stat()
        cache_key = (str(path), st.st_mtime_ns, st.st_size)
        cached = g_inspect_cache.get(cache_key)
        if cached is not None:
            return cached
        size = st.st_size
        sha = hashlib.sha256()
        with open(path, 'rb') as f:
            head_sample = f.read(256 * 1024)
            sha.update(head_sample)
            while chunk := f.read(65536):
                sha.update(chunk)
        hash_str = sha.hexdigest()

        # Shannon Entropy
        entropy = 0.0
        sample = head_sample[:65536]
        if sample:
            counts = {}
            for b in sample:
                counts[b] = counts.get(b, 0) + 1
            for c in counts.values():
                prob = c / len(sample)
                entropy -= prob * math.log2(prob)
        entropy = round(entropy, 2)

        # Arch & Language Detection
        arch = "Interpreted Script"
        lang = "Script"
        is_elf = False
        if head_sample.startswith(b"\x7fELF"):
            is_elf = True
            machine = int.from_bytes(head_sample[18:20], "little") if len(head_sample) >= 20 else 0
            arch = "ELF64 x86-64" if machine == 62 else "ELF Binary"
            if b"rustc" in head_sample:
                lang = "Rust"
            elif b"GCC:" in head_sample and (b"_Z" in head_sample or b"cplus" in head_sample or b"std::" in head_sample):
                lang = "C++"
            elif b"GCC:" in head_sample:
                lang = "C"
            elif b"Go buildid" in head_sample:
                lang = "Go"
            else:
                lang = "Native"
            if "asm" in path.name.lower() or b"nasm" in head_sample:
                lang = "C / ASM"
        elif head_sample.startswith(b"#!"):
            first_line = head_sample.split(b"\n")[0].decode("utf-8", errors="ignore")
            if "python" in first_line:
                lang = "Python"
            elif "node" in first_line:
                lang = "Node.js"
            elif "ruby" in first_line:
                lang = "Ruby"
            elif "perl" in first_line:
                lang = "Perl"
            elif "bash" in first_line or "sh" in first_line:
                lang = "Shell"

        # Dynamic Classification (Malware vs Normal)
        name_lower = path.name.lower()
        is_malware = any(k in name_lower for k in [
            "malware", "botnet", "dropper", "credstealer", "antidebug",
            "apt-sim", "hw-asm", "sim-", "behavior-showcase",
            "trojan", "ransom", "exploit"
        ])
        btype = "malware" if is_malware else "normal"

        # Human-readable title and description without redundant language repetition
        clean_name = path.name.replace("adv_", "").replace("test_", "").replace("test-", "").replace("_", " ").replace("-", " ").title()
        display_name = clean_name if lang.lower() in clean_name.lower() else f"{lang} · {clean_name}"
        desc = f"{arch} · {lang} ({round(size / 1024, 1)} KB) · Entropy: {entropy}"

        try:
            rel_str = str(path.relative_to(PROJECT_ROOT))
        except ValueError:
            rel_str = str(path)

        result = {
            "id": path.stem,
            "name": display_name,
            "lang": lang,
            "type": btype,
            "path": rel_str,
            "desc": desc,
            "meta": {
                "path": rel_str,
                "name": path.name,
                "size_bytes": size,
                "size_kb": round(size / 1024, 1),
                "sha256": hash_str,
                "is_elf": is_elf,
                "arch": arch,
                "entropy": entropy,
                "entropy_label": "High / Encrypted" if entropy > 7.0 else "Packed / Compressed" if entropy > 6.0 else "Standard / Plaintext"
            }
        }
        if len(g_inspect_cache) >= 128:
            g_inspect_cache.clear()
        g_inspect_cache[cache_key] = result
        return result
    except Exception as e:
        print(f"[-] Error inspecting {p}: {e}")
        return None


def scan_catalog(target_dirs=None):
    """Dynamically discovers all executable test binaries, tools, and uploaded samples."""
    discovered = []
    if target_dirs is None:
        search_dirs = [
            PROJECT_ROOT / "tests" / "bin",
            PROJECT_ROOT / "examples" / "bin",
            PROJECT_ROOT / "uploads"
        ]
    else:
        search_dirs = [Path(d).resolve() for d in target_dirs]

    seen_paths = set()
    for d in search_dirs:
        if not d.exists() or not d.is_dir():
            continue
        for f in sorted(d.iterdir()):
            if not f.is_file():
                continue
            if f.suffix in [".o", ".d", ".txt", ".json", ".dot", ".log", ".html", ".md", ".rs", ".c", ".cpp", ".py", ".js", ".rb", ".pl"]:
                continue
            st = f.stat()
            is_exec = bool(st.st_mode & 0o111)
            if not is_exec:
                try:
                    with open(f, "rb") as fp:
                        mag = fp.read(4)
                    if not (mag.startswith(b"\x7fELF") or mag.startswith(b"#!")):
                        continue
                except Exception:
                    continue
            item = inspect_binary(f)
            if item and item["path"] not in seen_paths:
                seen_paths.add(item["path"])
                discovered.append(item)
    return discovered


def get_file_metadata(path_str):
    """Retrieves dynamic metadata for ANY relative or absolute path on the system."""
    target = Path(path_str)
    if not target.is_absolute():
        target = (PROJECT_ROOT / path_str).resolve()
    info = inspect_binary(target)
    return info["meta"] if info else None

