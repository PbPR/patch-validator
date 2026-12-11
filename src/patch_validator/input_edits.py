"""Apply model-proposed byte edits relative to an original seed."""
from __future__ import annotations


def apply_edits(seed: bytes, edits: list[dict]) -> bytes:
    if not edits:
        raise ValueError("at least one seed edit is required")
    ordered = sorted(edits, key=lambda edit: edit["offset"], reverse=True)
    end_of_next = len(seed) + 1
    data = bytearray(seed)
    for edit in ordered:
        offset, delete = edit["offset"], edit["delete"]
        if not isinstance(offset, int) or not isinstance(delete, int):
            raise ValueError("edit offset and delete must be integers")
        if offset < 0 or delete < 0 or offset + delete > len(seed):
            raise ValueError("edit is outside the original seed")
        if offset >= end_of_next or offset + delete > end_of_next:
            raise ValueError("seed edits overlap or share an offset")
        insert = bytes.fromhex(edit["insert_hex"])
        data[offset:offset + delete] = insert
        end_of_next = offset
    if len(data) > 1_048_576:
        raise ValueError("edited input exceeds 1 MiB")
    return bytes(data)


def materialize_candidate(seed: bytes, mode: str, edits: list[dict], data_hex: str) -> bytes:
    if mode == "edit":
        if data_hex:
            raise ValueError("edit candidate also supplied complete input")
        data = apply_edits(seed, edits)
    elif mode == "new":
        if edits:
            raise ValueError("new candidate also supplied seed edits")
        data = bytes.fromhex(data_hex)
    else:
        raise ValueError(f"unknown candidate mode: {mode}")
    if len(data) > 1_048_576:
        raise ValueError("candidate exceeds 1 MiB")
    return data
