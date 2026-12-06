import copy

import pytest

from eap.config import lab, world


@pytest.fixture
def W():
    return copy.deepcopy(world())


@pytest.fixture
def L():
    return copy.deepcopy(lab())
