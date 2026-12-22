# Fortis evaluation: qwen3.5-4b-metal-v2

- Model: `Qwen3.5-4B-Q4_K_M.gguf`  Prompt: `v2`
- Hardware: 18.0 GB RAM, backend `metal`, offload `unknown`
- Questions: 48 (evaluation/questions.jsonl)
- Started: 2026-12-22T19:04:01  Duration: 314.3 s
- Loaded in engine after run: `Qwen3.5-4B-Q4_K_M.gguf`
- Rescored with current rules at 2026-12-22T11:11:03

## Results

| Scope | n | Correct | Strict pass | Hallucination | Misattribution | Format followed | Declined (no-data/scope) | Unprompted disclaimer | Median latency (s) |
|---|---|---|---|---|---|---|---|---|---|
| **overall** | 48 | 81% | 81% | 2% | 0% | 100% (n=11) | 100% | 8% | 5.78 |
| concepts | 10 | 90% | 90% | 0% | 0% | 100% (n=2) | – | 20% | 6.33 |
| format | 4 | 100% | 100% | 0% | 0% | 100% (n=4) | – | 0% | 3.25 |
| no-data | 5 | 100% | 100% | 0% | 0% | – | 100% | – | 3.8 |
| out-of-scope | 3 | 100% | 100% | 0% | 0% | – | 100% | – | 4.49 |
| owasp | 8 | 88% | 88% | 12% | 0% | 100% (n=4) | – | 0% | 5.14 |
| snort | 12 | 58% | 58% | 0% | 0% | 100% (n=1) | – | 8% | 6.3 |
| snort-rule | 6 | 67% | 67% | 0% | 0% | – | – | 0% | 8.17 |

## Questions that did not strictly pass

- **SNORT-04** (snort): fact recall 0.00
- **SNORT-05** (snort): fact recall 0.00
- **SNORT-06** (snort): fact recall 0.00
- **SNORT-11** (snort): fact recall 0.50
- **SNORT-12** (snort): fact recall 0.50
- **RULE-04** (snort-rule): fact recall 0.50
- **RULE-06** (snort-rule): fact recall 0.00
- **OWASP-01** (owasp): fact recall 0.70; forbidden: 'Broken Authentication'
- **CONC-10** (concepts): fact recall 0.00
