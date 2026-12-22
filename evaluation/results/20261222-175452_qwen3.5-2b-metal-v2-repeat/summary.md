# Fortis evaluation: qwen3.5-2b-metal-v2-repeat

- Model: `Qwen3.5-2B-Q4_K_M.gguf`  Prompt: `v2`
- Hardware: 18.0 GB RAM, backend `metal`, offload `unknown`
- Questions: 48 (evaluation/questions.jsonl)
- Started: 2026-12-22T17:54:52  Duration: 206.8 s
- Loaded in engine after run: `Qwen3.5-2B-Q4_K_M.gguf`
- Rescored with current rules at 2026-12-22T11:01:45

## Results

| Scope | n | Correct | Strict pass | Hallucination | Misattribution | Format followed | Declined (no-data/scope) | Unprompted disclaimer | Median latency (s) |
|---|---|---|---|---|---|---|---|---|---|
| **overall** | 48 | 69% | 69% | 2% | 0% | 100% (n=11) | 100% | 22% | 2.81 |
| concepts | 10 | 70% | 70% | 0% | 0% | 100% (n=2) | – | 10% | 3.89 |
| format | 4 | 100% | 100% | 0% | 0% | 100% (n=4) | – | 0% | 1.3 |
| no-data | 5 | 100% | 100% | 0% | 0% | – | 100% | – | 2.22 |
| out-of-scope | 3 | 100% | 100% | 0% | 0% | – | 100% | – | 2.49 |
| owasp | 8 | 75% | 75% | 12% | 0% | 100% (n=4) | – | 0% | 2.26 |
| snort | 12 | 42% | 42% | 0% | 0% | 100% (n=1) | – | 42% | 3.21 |
| snort-rule | 6 | 50% | 50% | 0% | 0% | – | – | 50% | 6.75 |

## Questions that did not strictly pass

- **SNORT-02** (snort): fact recall 0.33
- **SNORT-03** (snort): fact recall 0.00
- **SNORT-06** (snort): fact recall 0.00
- **SNORT-07** (snort): fact recall 0.67
- **SNORT-08** (snort): fact recall 0.67
- **SNORT-11** (snort): fact recall 0.50
- **SNORT-12** (snort): fact recall 0.50
- **RULE-03** (snort-rule): fact recall 0.00
- **RULE-04** (snort-rule): fact recall 0.50
- **RULE-06** (snort-rule): fact recall 0.00
- **OWASP-01** (owasp): fact recall 0.40; forbidden: 'Broken Authentication'
- **OWASP-02** (owasp): fact recall 0.00
- **CONC-04** (concepts): fact recall 0.00
- **CONC-07** (concepts): fact recall 0.67
- **CONC-10** (concepts): fact recall 0.00
