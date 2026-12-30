from copy import copy

import pytest

from dp_handshake import DpHandshakeInitiator, perform_handshake


@pytest.mark.parametrize("invalid", [bytes(32), bytes(31), bytes(33)])
def test_failed_exchange_is_consumed(invalid):
    local = DpHandshakeInitiator()
    with pytest.raises(ValueError):
        local.complete(invalid)
    with pytest.raises(ValueError, match="consumed"):
        local.complete(DpHandshakeInitiator().public_bytes())


def test_success_is_consumed():
    a, b = perform_handshake()
    assert a == b
    local, remote = DpHandshakeInitiator(), DpHandshakeInitiator()
    local.complete(remote.public_bytes())
    with pytest.raises(ValueError, match="consumed"):
        local.complete(remote.public_bytes())


def test_ephemeral_state_cannot_be_copied():
    with pytest.raises(TypeError):
        copy(DpHandshakeInitiator())
