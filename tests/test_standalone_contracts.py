from __future__ import annotations

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_PACKET_SHA256 = "d412a1602eca932c15148c4ea94561bbda91516f4c124a9f5da2094f5c68dca0"


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_application_specific_name_is_absent():
    forbidden = "hyper" + "lake"
    offenders = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix in {".bin", ".zip", ".pyc"}:
            continue
        if path == Path(__file__).resolve():
            continue
        try:
            body = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if forbidden in body.lower():
            offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []


def test_wire_constants_match_all_four_ports():
    assert "#define DP_PACKET_LEN (8 + 8 + 1 + 1 + DP_CIPHERTEXT_FIELD_LEN + 32 + 32) /* 338 */" in text("c/dp_packet.h")
    assert "PACKET_LEN = PACKET_STRUCT.size" in text("python/dp_packet.py")
    assert "const PacketLen = 8 + 8 + 1 + 1 + ciphertextFieldLen + 32 + 32" in text("go/packet.go")
    assert "pub const PACKET_LEN: usize = 8 + 8 + 1 + 1 + CIPHERTEXT_FIELD_LEN + 32 + 32;" in text("rust/src/packet.rs")


def test_block240_constants_match_all_four_ports():
    assert "#define DP_B240_PAYLOAD_LEN 240u" in text("c/dp_block240.h")
    assert "PAYLOAD_LEN = 240" in text("python/dp_block240.py")
    assert re.search(r"Block240PayloadLen\s*=\s*240", text("go/block240.go"))
    assert "pub const BLOCK240_PAYLOAD_LEN: usize = 240;" in text("rust/src/block240.rs")


def test_commitment_message_remains_46_bytes():
    assert "#define DP_PULSE_MESSAGE_LEN (6 + DP_COMMITMENT_LEN + 8) /* 46 */" in text("c/dp_packet.h")
    assert "PULSE_MESSAGE_LEN = 46" in text("python/dp_packet.py")
    assert "const pulseMessageLen = 46" in text("go/packet.go")
    assert "pub const PULSE_MESSAGE_LEN: usize = 46;" in text("rust/src/packet.rs")


def test_golden_packet_is_exact():
    packet = (ROOT / "interop/block240_v6_packet.bin").read_bytes()
    assert len(packet) == 338
    assert hashlib.sha256(packet).hexdigest() == EXPECTED_PACKET_SHA256


def test_four_interop_builders_pin_same_vector():
    for path in (
        "c/interop.c",
        "python/interop.py",
        "go/interop/interop.go",
        "rust/src/bin/interop.rs",
    ):
        body = text(path)
        assert "3132333435363738" in body
        assert "4142434445464748" in body


def test_build_files_use_neutral_profile_only():
    makefile = text("c/Makefile")
    assert "dp_block240.c" in makefile
    assert "test_block240_profile" in makefile
    rust_lib = text("rust/src/lib.rs")
    assert "pub mod block240;" in rust_lib
