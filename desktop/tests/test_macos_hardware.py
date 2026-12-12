"""
Regression tests for T-08 (docs/troubleshooting-log.md): on an Apple M3 Pro
with 18 GB RAM, Fortis reported "no NVIDIA GPU · 8 GB RAM", blocked the 4B
tier, and loaded models with n_gpu_layers=0 (Metal GPU unused).

- RAM: _ram_gb() only knew Windows and /proc/meminfo, so macOS fell through
  to the 8 GB default.
- Tier fit: the dialog compared min_vram_gb with NVIDIA VRAM only.
- Offload: _auto_gpu_layers() returned 0 whenever CUDA was unavailable.
"""
import types

import pytest

import engine.hardware as hardware
from core.config import settings
from engine.hardware import Hardware, suggest_tiers, tier_fits
from engine.model_manager import TIERS, tier_status

M3_PRO_MEMSIZE = 19327352832  # bytes reported by `sysctl -n hw.memsize` (18 GB)


# ---- RAM detection ----------------------------------------------------------

def test_ram_on_macos_uses_sysctl(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return types.SimpleNamespace(stdout=f"{M3_PRO_MEMSIZE}\n", returncode=0)

    monkeypatch.setattr(hardware.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(hardware.subprocess, "run", fake_run)
    assert hardware._ram_gb() == pytest.approx(18.0)
    assert calls == [["sysctl", "-n", "hw.memsize"]]


def test_ram_falls_back_to_sysconf_before_8gb_default(monkeypatch):
    def broken_run(*a, **k):
        raise OSError("no sysctl")

    monkeypatch.setattr(hardware.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(hardware.subprocess, "run", broken_run)
    monkeypatch.setattr(hardware.os, "sysconf",
                        lambda name: {"SC_PAGE_SIZE": 16384, "SC_PHYS_PAGES": M3_PRO_MEMSIZE // 16384}[name])
    assert hardware._ram_gb() == pytest.approx(18.0)


# ---- usable GPU memory --------------------------------------------------------

def test_gpu_mem_on_apple_silicon_is_metal_share_of_unified_memory():
    hw = Hardware(ram_gb=18.0, vram_gb=0.0, has_nvidia=False, metal=True)
    assert hw.gpu_mem_gb == pytest.approx(18.0 * hardware.METAL_GPU_MEM_FRACTION)


def test_gpu_mem_prefers_nvidia_vram_and_is_zero_without_gpu():
    assert Hardware(ram_gb=32.0, vram_gb=6.0, has_nvidia=True).gpu_mem_gb == 6.0
    assert Hardware(ram_gb=18.0, vram_gb=0.0, has_nvidia=False).gpu_mem_gb == 0.0


# ---- tier fit ---------------------------------------------------------------

def test_4b_fits_on_m3_pro_with_metal():
    hw = Hardware(ram_gb=18.0, vram_gb=0.0, has_nvidia=False, metal=True)
    assert tier_fits(TIERS["4b"], hw)
    assert all(tier_fits(info, hw) for info in TIERS.values())


def test_4b_fits_on_18gb_cpu_only_machine():
    """Without any GPU the model runs from RAM, so RAM decides."""
    hw = Hardware(ram_gb=18.0, vram_gb=0.0, has_nvidia=False)
    assert tier_fits(TIERS["4b"], hw)


def test_4b_does_not_fit_on_8gb_cpu_only_machine_but_2b_does():
    hw = Hardware(ram_gb=8.0, vram_gb=0.0, has_nvidia=False)
    assert not tier_fits(TIERS["4b"], hw)
    assert tier_fits(TIERS["2b"], hw)


def test_tier_status_reports_fits_from_server_side_rule():
    m3 = Hardware(ram_gb=18.0, vram_gb=0.0, has_nvidia=False, metal=True)
    small = Hardware(ram_gb=8.0, vram_gb=0.0, has_nvidia=False)
    assert tier_status(m3)["4b"]["fits"] is True
    assert tier_status(small)["4b"]["fits"] is False


def test_suggestion_on_m3_pro_is_no_longer_the_8gb_fallback():
    m3 = Hardware(ram_gb=18.0, vram_gb=0.0, has_nvidia=False, metal=True)
    old_view = Hardware(ram_gb=8.0, vram_gb=0.0, has_nvidia=False)
    assert suggest_tiers(old_view)["chat"] == "2b"
    assert suggest_tiers(m3)["chat"] != "2b"


# ---- GPU offload ------------------------------------------------------------

@pytest.fixture
def engine_state():
    import engine.llama_engine as le
    saved = dict(le._STATE)
    le._STATE.update({"model": None, "path": None, "error": None, "offload_level": None})
    yield le
    le._STATE.clear()
    le._STATE.update(saved)


def _model(tmp_path, mb=8):
    p = tmp_path / "m.gguf"
    p.write_bytes(b"\0" * (mb * 1024 * 1024))
    return str(p)


def test_auto_gpu_layers_offloads_fully_on_metal(engine_state, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "n_gpu_layers", -1)
    monkeypatch.setattr(settings, "n_ctx", 8192)
    monkeypatch.setattr("engine.hardware.can_use_cuda", lambda: False)
    monkeypatch.setattr("engine.hardware.can_use_metal", lambda: True)
    monkeypatch.setattr("engine.hardware.metal_free_gb", lambda: 11.9)
    assert engine_state._auto_gpu_layers(_model(tmp_path)) == 999


def test_auto_gpu_layers_still_zero_without_cuda_or_metal(engine_state, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "n_gpu_layers", -1)
    monkeypatch.setattr("engine.hardware.can_use_cuda", lambda: False)
    monkeypatch.setattr("engine.hardware.can_use_metal", lambda: False)
    assert engine_state._auto_gpu_layers(_model(tmp_path)) == 0


def test_metal_load_failure_falls_back_to_cpu(engine_state, monkeypatch, tmp_path):
    """Metal errors are generic, not CUDA OOM text; the load must still step
    down to CPU instead of failing."""
    import sys

    constructed = []

    class FakeLlama:
        def __init__(self, **kwargs):
            constructed.append(kwargs["n_gpu_layers"])
            if kwargs["n_gpu_layers"] > 0:
                raise ValueError("Failed to load model from file")

        def create_chat_completion(self, **kwargs):
            return {"choices": [{"message": {"content": "ok"}}]}

    fake = types.ModuleType("llama_cpp")
    fake.Llama = FakeLlama
    monkeypatch.setitem(sys.modules, "llama_cpp", fake)
    path = _model(tmp_path)
    monkeypatch.setattr(engine_state, "current_model_path", lambda: path)
    monkeypatch.setattr(settings, "n_gpu_layers", 999)
    monkeypatch.setattr("engine.hardware.can_use_cuda", lambda: False)
    monkeypatch.setattr("engine.hardware.can_use_metal", lambda: True)
    engine_state._load_sync()
    assert constructed[0] == 999 and constructed[-1] == 0
    assert engine_state._STATE["model"] is not None


def test_backend_wheel_reports_metal(monkeypatch):
    import sys
    import engine.llama_engine as le

    monkeypatch.setitem(sys.modules, "llama_cpp", types.ModuleType("llama_cpp"))
    monkeypatch.setattr("engine.hardware.cuda_marker_exists", lambda: False)
    monkeypatch.setattr("engine.hardware.can_use_metal", lambda: True)
    assert le._backend_wheel() == "metal"


def test_can_use_metal_requires_apple_silicon_and_gpu_build(monkeypatch):
    monkeypatch.undo()  # drop the conftest default so the real function runs
    import sys

    fake = types.ModuleType("llama_cpp")
    fake.llama_supports_gpu_offload = lambda: True
    monkeypatch.setitem(sys.modules, "llama_cpp", fake)
    monkeypatch.setattr(hardware.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(hardware.platform, "machine", lambda: "arm64")
    assert hardware.can_use_metal() is True
    monkeypatch.setattr(hardware.platform, "machine", lambda: "x86_64")
    assert hardware.can_use_metal() is False
    monkeypatch.setattr(hardware.platform, "machine", lambda: "arm64")
    fake.llama_supports_gpu_offload = lambda: False
    assert hardware.can_use_metal() is False
