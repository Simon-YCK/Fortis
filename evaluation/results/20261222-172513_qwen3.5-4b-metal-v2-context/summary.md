# Fortis evaluation: qwen3.5-4b-metal-v2-context

- Model: `Qwen3.5-4B-Q4_K_M.gguf`  Prompt: `v2-context`
- Hardware: 18.0 GB RAM, backend `metal`, offload `unknown`
- Questions: 48 (evaluation/questions.jsonl)
- Started: 2026-12-22T17:25:13  Duration: 967.2 s
- Rescored with current rules at 2026-12-22T09:50:54

## Results

| Scope | n | Correct | Strict pass | Hallucination | Misattribution | Format followed | Declined (no-data/scope) | Unprompted disclaimer | Median latency (s) |
|---|---|---|---|---|---|---|---|---|---|
| **overall** | 48 | 75% | 73% | 4% | 0% | 100% (n=11) | 100% | 42% | 19.93 |
| concepts | 10 | 70% | 70% | 0% | 0% | 100% (n=2) | – | 30% | 32.79 |
| format | 4 | 100% | 100% | 0% | 0% | 100% (n=4) | – | 0% | 3.12 |
| no-data | 5 | 100% | 100% | 0% | 0% | – | 100% | – | 7.88 |
| out-of-scope | 3 | 100% | 100% | 0% | 0% | – | 100% | – | 8.23 |
| owasp | 8 | 88% | 75% | 25% | 0% | 100% (n=4) | – | 0% | 10.5 |
| snort | 12 | 50% | 50% | 0% | 0% | 100% (n=1) | – | 75% | 20.71 |
| snort-rule | 6 | 67% | 67% | 0% | 0% | – | – | 83% | 31.16 |

## Questions that did not strictly pass

- **SNORT-02** (snort): fact recall 0.67
- **SNORT-04** (snort): fact recall 0.00
- **SNORT-05** (snort): fact recall 0.00
- **SNORT-07** (snort): fact recall 0.67
- **SNORT-11** (snort): fact recall 0.00
- **SNORT-12** (snort): fact recall 0.50
- **RULE-04** (snort-rule): fact recall 0.12
- **RULE-06** (snort-rule): fact recall 0.00
- **OWASP-01** (owasp): fact recall 0.60; forbidden: 'Broken Authentication'
- **OWASP-04** (owasp): forbidden: 'A07:2021'
- **CONC-04** (concepts): fact recall 0.67
- **CONC-07** (concepts): fact recall 0.67
- **CONC-10** (concepts): fact recall 0.00
