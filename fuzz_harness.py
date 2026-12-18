"""
Differential fuzz harness for LordofTheBrines.

Continuously enforces the two invariants that defeat the
Exception-Directed-Programming (EDP) scanner-evasion class
(Hide-and-Seek, USENIX Sec '26):

1. CRASH oracle: LordofTheBrines.scan_data never raises, whatever the
   input. A crafted input that crashes the scanner is a detection
   bypass: the campaign aborts and nothing is reported.

2. FAIL-CLOSED oracle: a mutant that still carries a raw dangerous
   GLOBAL text form (c<module>\\n), or that ends up marked as a
   parse-error / unscannable archive, must never receive a confident
   benign verdict (is_malicious False with confidence below the 0.5
   review floor). Payload-bearing and unparseable inputs fail closed.

Deterministic per seed. Mutants are capped at 64 KiB. Run:

    python3 fuzz_harness.py --rounds 2000 --seed 1337

Failing mutants are printed with their round index and written as hex
dumps to fuzz_failures.txt for fixture-ization into the test suite.

Static, execution-free analysis only: the oracles scan, they never
load.

Reference:
    https://www.usenix.org/system/files/usenixsecurity26-liu-tong.pdf
"""

import argparse
import io
import logging
import random
import struct
import sys
import zipfile
from typing import Dict, List

from extractor import _raw_dangerous_global_scan

logger = logging.getLogger("lordofthebrines.fuzz_harness")

MAX_MUTANT_BYTES = 64 * 1024
REVIEW_FLOOR = 0.50

_OPCODE_POOL = bytes(
    b"R\x85\x8c\x93t\x8f}]u.\x80\x94\x71XUq}()KJ"
)


def _short_binunicode(s: str) -> bytes:
    raw = s.encode()
    if len(raw) > 250:
        raise ValueError("seed string too long")
    return b"\x8c" + bytes([len(raw)]) + raw + b"\x94"


def _seed_templates() -> Dict[str, bytes]:
    """Dangerous, benign and EOP-shaped seed pickles."""
    return {
        # Dangerous GLOBAL shapes (tier-1 classifier).
        "posix_p2": b"\x80\x02cposix\nsystem\nU\x02id\x85R.",
        "doctest_p2": (
            b"\x80\x02cdoctest\ndebug_script\nX\x0e\x00\x00\x00"
            + b'print("PWNED")' + b"\x85R."
        ),
        "uuid_p4": b"\x80\x04" + _short_binunicode("uuid") + _short_binunicode("_get_command_stdout") + b"\x93" + _short_binunicode("id") + b"\x85R.",
        # Benign shapes.
        "dict_p2": b"\x80\x02}q\x00(U\x01aK\x01u.",
        "codecs_p4": (
            b"\x80\x04" + _short_binunicode("_codecs") + _short_binunicode("encode") + b"\x93"
            + b"X\x04\x00\x00\x00\x00\x01\x02\x03\x94\x85R."
        ),
        # EOP shapes: dangerous prefix, syntactically faulted tail.
        "truncated_posix_p2": b"\x80\x02cposix\nsystem\nU\x02id\x85R",
        "faulted_args_p4": (
            b"\x80\x04" + _short_binunicode("doctest") + _short_binunicode("debug_script")
            + b"\x93\x8c\xffid\x94\x85R."
        ),
    }


def _mutate(rng: random.Random, base: bytes) -> bytes:
    """Apply one mutation schedule step to a seed."""
    kind = rng.choice(
        ["flip", "opcode_splice", "truncate", "duplicate", "duplicate", "zip", "zip", "zip_corrupt"]
    )
    if kind == "flip" and len(base) > 2:
        out = bytearray(base)
        idx = rng.randrange(1, len(out))
        out[idx] ^= 1 << rng.randrange(8)
        return bytes(out)
    if kind == "opcode_splice" and len(base) > 2:
        out = bytearray(base)
        idx = rng.randrange(1, len(out))
        out[idx] = _OPCODE_POOL[rng.randrange(len(_OPCODE_POOL))]
        return bytes(out)
    if kind == "truncate" and len(base) > 8:
        return base[: rng.randrange(4, len(base))]
    if kind == "duplicate" and len(base) > 4:
        a = rng.randrange(0, len(base) - 2)
        b = rng.randrange(a + 1, len(base))
        seg = base[a:b]
        cut = rng.randrange(0, len(base))
        mutant = base[:cut] + seg + base[cut:]
        return mutant[:MAX_MUTANT_BYTES]
    # zip wrapping (with optional EOCD-level corruption)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("data.pkl", base)
        zf.writestr("config.json", b'{"seed": true}')
    blob = buf.getvalue()
    if kind == "zip_corrupt" and blob:
        mode = rng.choice(["double_eocd", "diskno", "cd_offset"])
        e = blob.rfind(b"PK\x05\x06")
        if e != -1:
            out = bytearray(blob)
            if mode == "double_eocd":
                blob = bytes(out) + blob[e : e + 22]
            elif mode == "diskno":
                struct.pack_into("<H", out, e + 4, 1)
                blob = bytes(out)
            elif mode == "cd_offset":
                struct.pack_into("<I", out, e + 16, len(blob) + 4096)
                blob = bytes(out)
    return blob[:MAX_MUTANT_BYTES]


def _check_invariants(detector, data: bytes, name: str) -> List[Dict]:
    """Run both oracles against one mutant. Returns failure records."""
    failures: List[Dict] = []
    try:
        result = detector.scan_data(data, name)
    except Exception as e:  # CRASH oracle violation
        return [
            {
                "oracle": "crash",
                "error": f"{type(e).__name__}: {e}",
                "hex": data.hex(),
            }
        ]
    features = result.features or {}
    danger = (
        _raw_dangerous_global_scan(data) > 0
        or bool(features.get("pickle_parse_error"))
        or bool(features.get("zip_unscannable"))
    )
    if danger and not result.is_malicious and result.confidence < REVIEW_FLOOR:
        failures.append(
            {
                "oracle": "fail_closed",
                "confidence": result.confidence,
                "threat_type": result.threat_type,
                "explanation": result.explanation,
                "hex": data.hex(),
            }
        )
    return failures


def run_rounds(rounds: int, seed: int, verbose: bool = False) -> List[Dict]:
    """
    Fuzz the scanner for the given number of rounds with a fixed seed.
    Returns the list of invariant-violation records (empty on success).
    """
    from config import Config
    from detector import LordofTheBrines

    detector = LordofTheBrines(Config())
    rng = random.Random(seed)
    templates = _seed_templates()
    names = sorted(templates)
    failures: List[Dict] = []
    for i in range(rounds):
        template_name = names[rng.randrange(len(names))]
        mutant = _mutate(rng, templates[template_name])
        mutant_name = f"fuzz_{template_name}_{i}.pkl"
        for record in _check_invariants(detector, mutant, mutant_name):
            record["round"] = i
            record["template"] = template_name
            record["seed"] = seed
            failures.append(record)
            if verbose:
                logger.error(
                    f"round {i} ({template_name}): {record['oracle']} violation: "
                    f"{record.get('error') or record.get('explanation', '')[:120]}"
                )
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Differential fuzz harness for the LordofTheBrines invariants."
    )
    parser.add_argument("--rounds", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--out", type=str, default="fuzz_failures.txt")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    failures = run_rounds(args.rounds, args.seed, verbose=args.verbose)
    if failures:
        with open(args.out, "w") as f:
            for rec in failures:
                f.write(f"=== round {rec.get('round')} seed {rec.get('seed')} template {rec.get('template')} oracle {rec['oracle']}\n")
                f.write(f"confidence={rec.get('confidence')} threat={rec.get('threat_type')}\n")
                if rec.get("error"):
                    f.write(f"error={rec['error']}\n")
                if rec.get("explanation"):
                    f.write(f"explanation={rec['explanation']}\n")
                f.write(rec["hex"] + "\n")
        print(f"FUZZ FAILED: {args.rounds} mutants, {len(failures)} violations (written to {args.out})")
        return 1
    print(f"FUZZ OK: {args.rounds} mutants, 0 failures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
