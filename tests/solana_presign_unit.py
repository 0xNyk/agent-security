#!/usr/bin/env python3
"""Unit checks for parsed-inner decoding and new stake/create rules. Synthetic keys only."""
from __future__ import annotations

import runpy
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "solana-presign" / "check_tx.py"))
enc = M["b58encode"]
SIGNER, OTHER = M["SYNTHETIC_SIGNER"], M["SYNTHETIC_OTHER"]
STAKE, BPF, SYSTEM = M["STAKE_PROGRAM"], M["BPF_UPGRADEABLE_LOADER"], M["SYSTEM_PROGRAM"]
pp, consider = M["parse_parsed_instruction"], M["_consider"]
policy = M["load_policy"](
    f"signer = {enc(SIGNER)}\nmax_outflow_lamports = 5000\non_unknown = REVIEW\n"
    f"simulation = off\nallowed_programs = 11111111111111111111111111111111\n"
    f"allowed_recipients = {enc(SIGNER)}\n"
)
fails = 0


def rules(parsed):
    reasons, flow = [], {"lamports": 0, "tokens": []}
    consider(parsed, policy, reasons, flow)
    return {(r[1], r[0]) for r in reasons}


def check(label, cond):
    global fails
    print(("  ok  " if cond else "  FAIL ") + label)
    if not cond:
        fails += 1


def parsed(program, kind, info):
    return {"programId": enc(program), "parsed": {"type": kind, "info": info}}


r = rules(pp(parsed(STAKE, "authorize", {"stakeAccount": enc(OTHER), "authority": enc(SIGNER), "newAuthority": enc(OTHER)})))
check("parsed stake authorize BLOCK P11", ("BLOCK", "P11") in r)
r = rules(pp(parsed(BPF, "upgrade", {"programAccount": enc(OTHER)})))
check("parsed bpf upgrade BLOCK P12", any(x[1] == "P12" and x[0] == "BLOCK" for x in r))
r = rules(pp(parsed(SYSTEM, "transfer", {"source": enc(SIGNER), "destination": enc(OTHER), "lamports": 10})))
check("parsed system transfer hits P15", ("BLOCK", "P15") in r)
r = rules(pp(parsed(SYSTEM, "createAccount", {"source": enc(SIGNER), "newAccount": enc(OTHER), "lamports": 10, "space": 0, "owner": enc(SYSTEM)})))
check("parsed createAccount hits P15", ("BLOCK", "P15") in r)
raw_create = M["parse_system"](struct.pack("<IQQ", 0, 10, 0) + bytes(32), [SIGNER, OTHER])
check("raw CreateAccount hits P15", ("BLOCK", "P15") in rules(raw_create))
move = M["parse_stake"](struct.pack("<IQ", 16, 10), [OTHER, OTHER, SIGNER])
check("raw MoveStake decoded", move.get("kind") == "stake_move")
check("raw MoveStake REVIEW P11", ("REVIEW", "P11") in rules(move))
check("raw stake disc 15 not benign", M["parse_stake"](struct.pack("<I", 15), [OTHER]).get("kind") != "other")
r = rules(pp(parsed(STAKE, "moveLamports", {"source": enc(OTHER), "destination": enc(OTHER), "lamports": 10})))
check("parsed moveLamports REVIEW P11", ("REVIEW", "P11") in r)
print("---")
sys.exit(1 if fails else 0)
