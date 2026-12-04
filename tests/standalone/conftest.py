# Pull all features from the base ragger conftest (backend, navigator, device, ...).
pytest_plugins = ("ragger.conftest.base_conftest",)

import pytest

from application_client.flows import choose
from application_client.pqb_command_sender import PqbCommandSender


@pytest.fixture
def public_export(backend, device, navigator):
    """Allow the read APDUs used by tests that inspect device state."""
    client = PqbCommandSender(backend)
    with client.authorize_public_export():
        choose(device, navigator, True, ("Share for 10 min", "Reject"))
    backend.wait_for_home_screen()
