"""
Measure llama.cpp generation speed with and without GPU offload (T-08).

Loads the same GGUF with each n_gpu_layers value, asks one fixed question,
and prints load time, answer time and tokens per second. Each setting runs
--runs times after one warm-up, so the numbers exclude first-load effects.

    .venv/bin/python tools/bench_gpu_offload.py                 # active model, 0 vs 999
    .venv/bin/python tools/bench_gpu_offload.py --model PATH --layers 0 999 --runs 3

0 = CPU only (what Fortis did on every Mac before T-08), 999 = all layers on
the GPU (Metal on Apple Silicon, CUDA on NVIDIA).
"""
import argparse
import os
import platform
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PROMPT = "Explain the difference between an IDS and an IPS in about 100 words."


def _default_model() -> str:
    from engine.llama_engine import current_model_path
    path = current_model_path()
    if not path:
        sys.exit("No active model. Download one in the Fortis Model dialog, or pass --model.")
    return path


def bench(llama_cls, model: str, layers: int, runs: int, max_tokens: int, n_ctx: int) -> dict:
    t0 = time.perf_counter()
    llm = llama_cls(model_path=model, n_gpu_layers=layers, n_ctx=n_ctx, verbose=False)
    load_s = time.perf_counter() - t0
    messages = [{"role": "user", "content": PROMPT}]
    llm.create_chat_completion(messages=messages, max_tokens=8, temperature=0.0)  # warm-up
    times, rates = [], []
    for _ in range(runs):
        t = time.perf_counter()
        out = llm.create_chat_completion(messages=messages, max_tokens=max_tokens, temperature=0.0)
        dt = time.perf_counter() - t
        tokens = out.get("usage", {}).get("completion_tokens", 0)
        times.append(dt)
        rates.append(tokens / dt if dt > 0 else 0.0)
    del llm
    return {
        "layers": layers,
        "load_s": load_s,
        "answer_s": statistics.median(times),
        "tok_s": statistics.median(rates),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", help="GGUF path (default: Fortis's active model)")
    ap.add_argument("--layers", type=int, nargs="+", default=[0, 999])
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--max-tokens", type=int, default=160)
    ap.add_argument("--n-ctx", type=int, default=4096)
    args = ap.parse_args()

    import llama_cpp

    model = args.model or _default_model()
    gpu_build = bool(getattr(llama_cpp, "llama_supports_gpu_offload", lambda: False)())
    print(f"model:            {os.path.basename(model)}")
    print(f"llama-cpp-python: {getattr(llama_cpp, '__version__', '?')}  (GPU offload supported: {gpu_build})")
    print(f"machine:          {platform.system()} {platform.machine()}  Python {platform.python_version()}")
    print(f"prompt:           {PROMPT!r}  max_tokens={args.max_tokens}  runs={args.runs} (median)")
    print()
    print(f"{'n_gpu_layers':>12} {'load (s)':>9} {'answer (s)':>11} {'tokens/s':>9}")
    results = []
    for layers in args.layers:
        r = bench(llama_cpp.Llama, model, layers, args.runs, args.max_tokens, args.n_ctx)
        results.append(r)
        print(f"{r['layers']:>12} {r['load_s']:>9.1f} {r['answer_s']:>11.2f} {r['tok_s']:>9.1f}")
    base = next((r for r in results if r["layers"] == 0), None)
    if base and base["tok_s"] > 0:
        for r in results:
            if r["layers"] != 0:
                print(f"\nspeed-up at n_gpu_layers={r['layers']}: {r['tok_s'] / base['tok_s']:.1f}x tokens/s vs CPU")


if __name__ == "__main__":
    main()
