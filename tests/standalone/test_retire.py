"""RETIRE: a vault that can never disclose again."""

import pytest

pytestmark = pytest.mark.usefixtures("public_export")
from application_client import fixtures as fx
from application_client.bitcoin import TxOut
from application_client.flows import RETIRE_LOOKUP, allocate, allocate_and_fund, choose, refused, retire_review, withdraw
from application_client.pqb_command_sender import Errors, Ins, PqbCommandSender, Status
from application_client.verify import check_disclosure
from ragger.error import ExceptionRAPDU


def test_retire_exposed_vault(backend, device, navigator, scenario_navigator, test_name, default_screenshot_path):
    client = PqbCommandSender(backend)
    sweep = allocate_and_fund(backend, device, navigator, scenario_navigator)
    req = fx.withdrawal(0, sweep, 0, [TxOut(95_000, fx.P2TR_DESTINATION)])
    check_disclosure(req, withdraw(backend, device, navigator, req))
    assert client.get_vault(0).status == Status.EXPOSED
    with client.retire(0):
        choose(device, navigator, True, RETIRE_LOOKUP)
        # Nano snapshots pin the fingerprint, disclosed status, permanent
        # warning and final approval; touch reviews still exercise long press.
        compare = (test_name, default_screenshot_path) if device.is_nano else None
        retire_review(device, navigator, True, compare,
                      screen_change_before_first_instruction=False)
    assert client.get_async_response().data == b""
    backend.wait_for_home_screen()
    # In a fresh namespace the record is dropped; the index stays reserved.
    vault = client.get_vault(0)
    assert (vault.status, vault.funded) == (Status.RESERVED, False)
    state = client.get_state()
    assert (state.namespace, state.next_v, state.records) == (1, 1, 0)
    # Not even the exact retry.
    client.stream_withdraw(req)
    refused(Errors.SW_VAULT_STATE, client.send, Ins.WITHDRAW, 3)
    with pytest.raises(ExceptionRAPDU) as e:
        with client.retire(0):
            choose(device, navigator, True, RETIRE_LOOKUP)
    assert e.value.status == Errors.SW_VAULT_STATE
    backend.wait_for_home_screen()
    # The next allocation takes the next index.
    v, _, _ = allocate(backend, device, navigator)
    assert v == 1


def test_retire_funded_undisclosed_vault_is_refused(backend, device, navigator, scenario_navigator):
    client = PqbCommandSender(backend)
    sweep = allocate_and_fund(backend, device, navigator, scenario_navigator)
    before = client.get_vault(0)
    assert (before.status, before.funded) == (Status.ALLOCATED, True)
    assert client.get_state().records == 1

    with pytest.raises(ExceptionRAPDU) as e:
        with client.retire(0):
            choose(device, navigator, True, RETIRE_LOOKUP)
    assert e.value.status == Errors.SW_VAULT_STATE
    backend.wait_for_home_screen()
    after = client.get_vault(0)
    assert (after.status, after.funded) == (Status.ALLOCATED, True)
    assert client.get_state().records == 1

    # The refused retirement did not consume the one withdrawal disclosure.
    req = fx.withdrawal(0, sweep, 0, [TxOut(95_000, fx.P2TR_DESTINATION)])
    check_disclosure(req, withdraw(backend, device, navigator, req))
    assert client.get_vault(0).status == Status.EXPOSED


def test_retire_cancel(backend, device, navigator):
    client = PqbCommandSender(backend)
    allocate(backend, device, navigator, first=True)
    with pytest.raises(ExceptionRAPDU) as e:
        with client.retire(0):
            choose(device, navigator, False, RETIRE_LOOKUP)
    assert e.value.status == Errors.SW_DENY
    backend.wait_for_home_screen()
    assert client.get_vault(0).status == Status.ALLOCATED
    assert client.get_state().records == 1


def test_retire_final_review_reject(backend, device, navigator):
    client = PqbCommandSender(backend)
    allocate(backend, device, navigator, first=True)
    with pytest.raises(ExceptionRAPDU) as e:
        with client.retire(0):
            choose(device, navigator, True, RETIRE_LOOKUP)
            retire_review(device, navigator, False,
                          screen_change_before_first_instruction=False)
    assert e.value.status == Errors.SW_DENY
    backend.wait_for_home_screen()
    assert (client.get_vault(0).status, client.get_state().records) == (Status.ALLOCATED, 1)
