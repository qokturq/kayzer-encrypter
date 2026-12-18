import os
import sys
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kayzer.crypto import KdfParams  # noqa: E402

PASSWORD = "Güçlü-Parola_123!"


@pytest.fixture
def fast_kdf():
    """Testlerde Argon2 maliyetini düşürür (üretimde 128 MiB / t=3 / p=4)."""
    return KdfParams(time_cost=1, memory_kib=64, parallelism=1)


@pytest.fixture
def password():
    return PASSWORD


@pytest.fixture
def make_file(tmp_path):
    def _make(name="data.bin", content="merhaba dünya".encode() * 100):
        p = tmp_path / name
        p.write_bytes(content)
        return p
    return _make


def files_in(directory: Path):
    return sorted(p.name for p in directory.iterdir())
