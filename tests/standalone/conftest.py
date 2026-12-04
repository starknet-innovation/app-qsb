# Pull all features from the base ragger conftest (backend, navigator, device, ...).
pytest_plugins = ("ragger.conftest.base_conftest",)

import pytest
from contextlib import contextmanager
from ragger.error import ExceptionRAPDU

from application_client.flows import choose
from application_client.pqb_command_sender import Errors, Ins, PqbCommandSender


@pytest.fixture
def public_export(backend, device, navigator, monkeypatch):
    """Approve and renew broad export consent for functional host flows."""
    client = PqbCommandSender(backend)

    def authorize():
        with client.authorize_public_export():
            choose(device, navigator, True, ("Share for 10 min", "Reject"))
        backend.wait_for_home_screen()

    original_send = PqbCommandSender.send
    original_send_async = PqbCommandSender.send_async
    protected = {Ins.GET_COMMITMENTS, Ins.GET_SCRIPT, Ins.GET_STATE, Ins.ALLOCATE}

    def send(self, ins, p1=0, data=b""):
        needs_export = (ins in protected or ins in (Ins.GET_VAULT, Ins.GET_DEPOSIT_ADDRESS)
                        and p1 == 0 or ins in (Ins.SIGN_DEPOSIT, Ins.WITHDRAW) and p1 == 0)
        try:
            return original_send(self, ins, p1, data)
        except ExceptionRAPDU as e:
            if not needs_export or e.status != Errors.SW_PUBLIC_EXPORT_UNAUTHORIZED:
                raise
            authorize()
            return original_send(self, ins, p1, data)

    monkeypatch.setattr(PqbCommandSender, "send", send)
    @contextmanager
    def send_async(self, ins, p1=0, data=b""):
        if ins == Ins.ALLOCATE:
            authorize()
        with original_send_async(self, ins, p1, data):
            yield

    monkeypatch.setattr(PqbCommandSender, "send_async", send_async)
    authorize()
