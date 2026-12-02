from pathlib import Path

import pytest

from cloudsentinel import detection, engine, inventory

SAMPLES = Path(__file__).parent.parent / "samples"


@pytest.fixture
def snapshot():
    return inventory.load_file(SAMPLES / "environment.json")


@pytest.fixture
def events():
    return detection.load_events(SAMPLES / "events.jsonl")


@pytest.fixture
def report(snapshot, events):
    return engine.analyze(snapshot, events)
