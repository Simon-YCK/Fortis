"""
Hardware detection for model tier selection.

Detects, best-effort and without hard dependencies:
- NVIDIA VRAM, total and free (pynvml if available, else nvidia-smi CLI)
- system RAM
- logical core count (hyperthreading-adjusted estimate for worker threads)
- CUDA availability for llama.cpp (presence of an NVIDIA driver is treated
  as the proxy; whether the installed wheel actually has CUDA is checked by
  the setup script at install time and recorded to a marker file)
"""
import ctypes
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass
from typing import Dict


# Apple Silicon GPUs share system ("unified") memory. Metal lets one process
# use roughly two thirds of it by default (recommendedMaxWorkingSetSize), so
# that share is what counts as GPU memory for tier sizing and offload.
METAL_GPU_MEM_FRACTION = 0.66

# CPU-only inference must fit model + KV cache + the OS, Fortis itself and the
# embedding model in RAM. KV estimate matches llama_engine._auto_gpu_layers.
CPU_KV_FACTOR = 0.35
CPU_RESERVE_GB = 4.0


@dataclass
class Hardware:
    ram_gb: float
    vram_gb: float          # 0.0 if no dedicated NVIDIA GPU detected
    has_nvidia: bool
    metal: bool = False     # Apple Silicon with a Metal-capable llama.cpp build

    @property
    def gpu_mem_gb(self) -> float:
        """Memory usable for GPU offload: dedicated NVIDIA VRAM, else the
        Metal share of unified memory on Apple Silicon, else 0."""
        if self.vram_gb > 0:
            return self.vram_gb
        if self.metal:
            return unified_gpu_mem_gb(self.ram_gb)
        return 0.0


def is_apple_silicon() -> bool:
    return platform.system() == "Darwin" and platform.machine() == "arm64"


def llama_supports_gpu_offload() -> bool:
    """True when the installed llama.cpp build can offload to a GPU (Metal
    on macOS, CUDA elsewhere). False if llama_cpp is missing."""
    try:
        import llama_cpp  # type: ignore
        fn = getattr(llama_cpp, "llama_supports_gpu_offload", None)
        return bool(fn()) if fn else False
    except Exception:
        return False


def can_use_metal() -> bool:
    """True on Apple Silicon when the llama.cpp build supports GPU offload."""
    return is_apple_silicon() and llama_supports_gpu_offload()


def unified_gpu_mem_gb(ram_gb: float) -> float:
    return ram_gb * METAL_GPU_MEM_FRACTION


def metal_free_gb() -> float:
    """GPU memory budget on Apple Silicon, used to size layer offload."""
    return unified_gpu_mem_gb(_ram_gb())


def tier_fits(info: Dict, hw: "Hardware") -> bool:
    """Whether a model tier can run on this machine.

    It fits if the GPU memory covers the tier's min_vram_gb (offloaded), or
    if it can run on the CPU: model + KV cache + CPU_RESERVE_GB within RAM.
    Tiers with min_vram_gb == 0 always fit.
    """
    need_gpu = float(info.get("min_vram_gb", 0.0) or 0.0)
    if need_gpu <= 0:
        return True
    if hw.gpu_mem_gb >= need_gpu:
        return True
    size = float(info.get("size_gb", 0.0) or 0.0)
    return hw.ram_gb >= size * (1 + CPU_KV_FACTOR) + CPU_RESERVE_GB


def cuda_marker_exists() -> bool:
    """True when the setup script recorded a verified CUDA llama-cpp wheel."""
    marker = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".llama-cuda-ok")
    return os.path.exists(marker)


def can_use_cuda() -> bool:
    """True when the llama-cpp wheel is believed to have CUDA support: an
    NVIDIA GPU is present AND the install-time marker was written by the
    setup script (which verified the CUDA wheel imported)."""
    return _vram_gb() > 0.0 and cuda_marker_exists()


def free_vram_gb() -> float:
    """Free (not total) VRAM on GPU 0, used to size partial layer offload.
    0.0 when no NVIDIA GPU is present or the query fails."""
    try:
        import pynvml  # type: ignore
        pynvml.nvmlInit()
        try:
            h = pynvml.nvmlDeviceGetHandleByIndex(0)
            return pynvml.nvmlDeviceGetMemoryInfo(h).free / (1024 ** 3)
        finally:
            pynvml.nvmlShutdown()
    except Exception:
        pass
    smi = shutil.which("nvidia-smi")
    if smi:
        try:
            out = subprocess.run(
                [smi, "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
                capture_output=True, text=True, timeout=5,
            )
            mb = int(out.stdout.strip().splitlines()[0])
            return mb / 1024.0
        except Exception:
            pass
    return 0.0


def physical_core_estimate() -> int:
    """Best-effort physical core count for llama.cpp worker threads: the
    logical count, halved when >= 16 logical CPUs (hyperthreading SMT
    assumption). settings.n_threads > 0 overrides the estimate."""
    try:
        from core.config import settings
        if settings.n_threads > 0:
            return int(settings.n_threads)
    except Exception:
        pass
    logical = os.cpu_count() or 0
    if logical >= 16:
        logical //= 2
    return max(1, logical)


def _ram_gb() -> float:
    try:
        if platform.system() == "Windows":
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]
            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
            return stat.ullTotalPhys / (1024 ** 3)
        elif platform.system() == "Darwin":
            # macOS has no /proc/meminfo; previously this fell through to the
            # 8 GB default on every Mac (T-08).
            out = subprocess.run(
                ["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=5,
            )
            return int(out.stdout.strip()) / (1024 ** 3)
        else:
            with open("/proc/meminfo") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        return int(line.split()[1]) / (1024 ** 2)
    except Exception:
        pass
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / (1024 ** 3)
    except (AttributeError, ValueError, OSError):
        pass
    return 8.0  # conservative default


def _vram_gb() -> float:
    # 1) pynvml if installed
    try:
        import pynvml  # type: ignore
        pynvml.nvmlInit()
        try:
            h = pynvml.nvmlDeviceGetHandleByIndex(0)
            return pynvml.nvmlDeviceGetMemoryInfo(h).total / (1024 ** 3)
        finally:
            pynvml.nvmlShutdown()
    except Exception:
        pass
    # 2) nvidia-smi CLI
    smi = shutil.which("nvidia-smi")
    if smi:
        try:
            out = subprocess.run(
                [smi, "--query-gpu=memory.total", "--format=csv,noheader,nounits"],
                capture_output=True, text=True, timeout=5,
            )
            mb = int(out.stdout.strip().splitlines()[0])
            return mb / 1024.0
        except Exception:
            pass
    return 0.0


def _has_nvidia() -> bool:
    return _vram_gb() > 0.0


def detect() -> Hardware:
    return Hardware(
        ram_gb=_ram_gb(), vram_gb=_vram_gb(), has_nvidia=_has_nvidia(), metal=can_use_metal(),
    )


def suggest_tiers(hw: Hardware) -> Dict[str, str]:
    """Picks model tier ids for each role based on hardware.

    GPU thresholds use hw.gpu_mem_gb: dedicated NVIDIA VRAM, or the Metal
    share of unified memory on Apple Silicon (T-08).
    
    Matrix:
    - vram_gb >= 5.5  -> {"chat": "8b-llama", "grc": "8b-llama", "code": "7b-coder", "osint": "7b-r1", "cti": "8b-llama"}
    - vram_gb >= 3.5  -> {"chat": "4b", "grc": "4b", "code": "3b-coder", "osint": "4b", "cti": "4b"}
    - vram_gb >= 1.8 or ram_gb >= 16 -> {"chat": "2b", "grc": "3b-llama", "code": "3b-coder", "osint": "2b", "cti": "2b"}
    - ram_gb >= 8 -> {"chat": "2b", "grc": "2b", "code": "1.5b-coder", "osint": "2b", "cti": "2b"}
    - else -> {"chat": "0.8b", "grc": "0.8b", "code": "1.5b-coder", "osint": "0.8b", "cti": "0.8b"}
    """
    from engine.model_manager import TIERS
    
    def _fallback(tier_id: str) -> str:
        return tier_id if tier_id in TIERS else "4b"
    
    gpu = hw.gpu_mem_gb
    if gpu >= 5.5:
        return {
            "chat": _fallback("8b-llama"),
            "grc": _fallback("8b-llama"),
            "code": _fallback("7b-coder"),
            "osint": _fallback("7b-r1"),
            "cti": _fallback("8b-llama"),
        }
    if gpu >= 3.5:
        return {
            "chat": _fallback("4b"),
            "grc": _fallback("4b"),
            "code": _fallback("3b-coder"),
            "osint": _fallback("4b"),
            "cti": _fallback("4b"),
        }
    if gpu >= 1.8 or hw.ram_gb >= 16:
        return {
            "chat": _fallback("2b"),
            "grc": _fallback("3b-llama"),
            "code": _fallback("3b-coder"),
            "osint": _fallback("2b"),
            "cti": _fallback("2b"),
        }
    if hw.ram_gb >= 8:
        return {
            "chat": _fallback("2b"),
            "grc": _fallback("2b"),
            "code": _fallback("1.5b-coder"),
            "osint": _fallback("2b"),
            "cti": _fallback("2b"),
        }
    return {
        "chat": _fallback("0.8b"),
        "grc": _fallback("0.8b"),
        "code": _fallback("1.5b-coder"),
        "osint": _fallback("0.8b"),
        "cti": _fallback("0.8b"),
    }


def suggest_tier(hw: Hardware) -> str:
    """Picks a model tier id for chat role. Delegates to suggest_tiers()."""
    return suggest_tiers(hw)["chat"]
