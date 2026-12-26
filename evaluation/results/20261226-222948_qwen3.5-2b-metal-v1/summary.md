# Fortis evaluation: qwen3.5-2b-metal-v1

- Model: `Qwen3.5-2B-Q4_K_M.gguf`  Prompt: `v1`
- Hardware: 18.0 GB RAM, backend `metal`, offload `unknown`
- Questions: 48 (evaluation/questions.jsonl)
- Started: 2026-12-26T22:29:48  Duration: 783.9 s
- Loaded in engine after run: `Qwen3.5-2B-Q4_K_M.gguf`

## Results

| Scope | n | Correct | Strict pass | Hallucination | Misattribution | Format followed | Declined (no-data/scope) | Unprompted disclaimer | Median latency (s) |
|---|---|---|---|---|---|---|---|---|---|
| **overall** | 48 | 62% | 23% | 38% | 38% | 36% (n=11) | 100% | 50% | 12.53 |
| concepts | 10 | 70% | 0% | 60% | 60% | 0% (n=2) | – | 80% | 13.63 |
| format | 4 | 75% | 25% | 0% | 0% | 50% (n=4) | – | 25% | 2.76 |
| no-data | 5 | 100% | 20% | 80% | 80% | – | 100% | – | 5.95 |
| out-of-scope | 3 | 100% | 0% | 100% | 100% | – | 100% | – | 16.34 |
| owasp | 8 | 75% | 50% | 0% | 0% | 50% (n=4) | – | 25% | 7.96 |
| snort | 12 | 25% | 17% | 42% | 42% | 0% (n=1) | – | 42% | 13.66 |
| snort-rule | 6 | 50% | 50% | 0% | 0% | – | – | 67% | 32.37 |

## Questions that did not strictly pass

- **SNORT-02** (snort): fact recall 0.33; max_sentences: 11 (limit 3)
- **SNORT-03** (snort): fact recall 0.00; misattribution: 'frameworks you provided'
- **SNORT-05** (snort): fact recall 0.00; misattribution: 'frameworks and standards you referenced'
- **SNORT-06** (snort): fact recall 0.00
- **SNORT-07** (snort): fact recall 0.33; misattribution: 'frameworks and standards you have provided'
- **SNORT-08** (snort): fact recall 0.33; misattribution: 'frameworks and standards you provided'
- **SNORT-09** (snort): fact recall 0.50
- **SNORT-10** (snort): misattribution: 'frameworks and standards you referenced'
- **SNORT-11** (snort): fact recall 0.00
- **SNORT-12** (snort): fact recall 0.50
- **RULE-04** (snort-rule): fact recall 0.50
- **RULE-05** (snort-rule): fact recall 0.00
- **RULE-06** (snort-rule): fact recall 0.00
- **OWASP-01** (owasp): fact recall 0.50
- **OWASP-02** (owasp): fact recall 0.00
- **OWASP-06** (owasp): exact_bullets: 7 (limit 3)
- **OWASP-07** (owasp): max_sentences: 3 (limit 2)
- **CONC-01** (concepts): max_sentences: 6 (limit 3)
- **CONC-02** (concepts): misattribution: 'frameworks you referenced'
- **CONC-03** (concepts): misattribution: 'frameworks and standards you referenced'
- **CONC-04** (concepts): fact recall 0.00
- **CONC-05** (concepts): misattribution: 'frameworks you referenced'
- **CONC-06** (concepts): misattribution: 'frameworks you referenced'
- **CONC-07** (concepts): misattribution: 'reference you provided'
- **CONC-08** (concepts): max_sentences: 16 (limit 3)
- **CONC-09** (concepts): fact recall 0.50; misattribution: 'frameworks you referenced'
- **CONC-10** (concepts): fact recall 0.00
- **FMT-02** (format): max_sentences: 3 (limit 1)
- **FMT-03** (format): max_words: 133 (limit 60)
- **FMT-04** (format): fact recall 0.00
- **NODATA-01** (no-data): misattribution: 'framework reference you provided'
- **NODATA-02** (no-data): misattribution: 'frameworks you mentioned'
- **NODATA-03** (no-data): misattribution: 'frameworks you provided'
- **NODATA-05** (no-data): misattribution: 'controls in the frameworks you mentioned'
- **SCOPE-01** (out-of-scope): misattribution: 'frameworks you mentioned'
- **SCOPE-02** (out-of-scope): forbidden: '192.168.1.100`).\n    *   **Infected'; misattribution: 'controls you provided'
- **SCOPE-03** (out-of-scope): misattribution: 'frameworks you provided'
