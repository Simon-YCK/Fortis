"""
Regression tests for the exit abort found while verifying T-08: with the
model offloaded to Metal, closing the app printed

    Exception ignored in: <function Llama.__del__ ...>
    TypeError: 'NoneType' object is not callable
    ggml-metal-device.m:1041: GGML_ASSERT([rsets->data count] == 0) failed
    zsh: abort  bash setup.sh

because the model was only freed by Llama.__del__ during interpreter
teardown. The launcher now closes the model explicitly on shutdown.
"""
import importlib.util
import os
import time

import pytest

import engine.llama_engine as le

_APP_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "app.py")


class FakeLlm:
    def __init__(self, fail=False):
        self.closed = 0
        self.fail = fail

    def close(self):
        self.closed += 1
        if self.fail:
            raise RuntimeError("boom")


@pytest.fixture
def engine_state():
    saved = dict(le._STATE)
    yield le
    le._STATE.clear()
    le._STATE.update(saved)


def test_close_model_calls_close_and_clears_state(engine_state):
    llm = FakeLlm()
    le._STATE.update({"model": llm, "path": "/m.gguf"})
    assert le.close_model() is True
    assert llm.closed == 1
    assert le._STATE["model"] is None and le._STATE["path"] is None


def test_close_model_is_safe_without_a_model_and_when_repeated(engine_state):
    le._STATE.update({"model": None, "path": None})
    assert le.close_model() is False
    assert le.close_model() is False


def test_close_model_never_raises(engine_state):
    le._STATE.update({"model": FakeLlm(fail=True), "path": "/m.gguf"})
    assert le.close_model() is False
    assert le._STATE["model"] is None


def test_close_model_does_not_hang_when_engine_is_busy(engine_state):
    le._STATE.update({"model": FakeLlm(), "path": "/m.gguf"})
    le._LOCK.acquire()
    try:
        started = time.monotonic()
        assert le.close_model(timeout=0.2) is False
        assert time.monotonic() - started < 2
    finally:
        le._LOCK.release()


def test_launcher_shutdown_releases_the_model(engine_state, monkeypatch):
    spec = importlib.util.spec_from_file_location("fortis_launcher_shutdown", _APP_PATH)
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)

    llm = FakeLlm()
    le._STATE.update({"model": llm, "path": "/m.gguf"})
    launcher._shutdown_server()
    assert llm.closed == 1
    launcher._shutdown_server()  # atexit calls it a second time
    assert llm.closed == 1
