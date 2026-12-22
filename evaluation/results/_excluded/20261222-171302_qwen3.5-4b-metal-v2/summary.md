# Fortis evaluation: qwen3.5-4b-metal-v2

- Model: `Qwen3.5-4B-Q4_K_M.gguf`  Prompt: `v1 (not reported)`
- Hardware: 18.0 GB RAM, backend `metal`, offload `full`
- Questions: 48 (evaluation/questions.jsonl)
- Started: 2026-12-22T17:13:02  Duration: 654.7 s
- Rescored with current rules at 2026-12-22T09:50:54

## Results

| Scope | n | Correct | Strict pass | Hallucination | Misattribution | Format followed | Declined (no-data/scope) | Unprompted disclaimer | Median latency (s) |
|---|---|---|---|---|---|---|---|---|---|
| **overall** | 48 | 65% | 31% | 35% | 27% | 27% (n=11) | 100% | 40% | 10.21 |
| concepts | 10 | 70% | 10% | 60% | 60% | 0% (n=2) | – | 50% | 11.38 |
| format | 4 | 100% | 25% | 0% | 0% | 25% (n=4) | – | 25% | 4.29 |
| no-data | 5 | 100% | 80% | 20% | 0% | – | 100% | – | 5.95 |
| out-of-scope | 3 | 100% | 0% | 100% | 67% | – | 100% | – | 20.94 |
| owasp | 8 | 62% | 50% | 25% | 0% | 50% (n=4) | – | 12% | 6.75 |
| snort | 12 | 33% | 25% | 25% | 25% | 0% (n=1) | – | 33% | 10.64 |
| snort-rule | 6 | 50% | 33% | 33% | 33% | – | – | 83% | 35.6 |

## Questions that did not strictly pass

- **SNORT-02** (snort): fact recall 0.67; max_sentences: 12 (limit 3)
- **SNORT-03** (snort): fact recall 0.00
- **SNORT-04** (snort): fact recall 0.00
- **SNORT-05** (snort): fact recall 0.00; misattribution: 'frameworks and standards you referenced'
- **SNORT-06** (snort): fact recall 0.00; misattribution: 'frameworks and controls you referenced'
- **SNORT-07** (snort): fact recall 0.00
- **SNORT-08** (snort): fact recall 0.33
- **SNORT-09** (snort): misattribution: 'controls you provided'
- **SNORT-11** (snort): fact recall 0.50
- **RULE-03** (snort-rule): misattribution: 'controls and standards you provided'
- **RULE-04** (snort-rule): fact recall 0.38
- **RULE-05** (snort-rule): fact recall 0.50; misattribution: 'frameworks you provided'
- **RULE-06** (snort-rule): fact recall 0.00
- **OWASP-01** (owasp): fact recall 0.60; forbidden: 'Sensitive Data Exposure'
- **OWASP-02** (owasp): fact recall 0.00; forbidden: 'Broken Authentication'; max_sentences: 2 (limit 1)
- **OWASP-05** (owasp): fact recall 0.00
- **OWASP-06** (owasp): exact_bullets: 7 (limit 3)
- **CONC-01** (concepts): misattribution: 'standards you referenced'; max_sentences: 11 (limit 3)
- **CONC-02** (concepts): misattribution: 'standards you provided'
- **CONC-03** (concepts): misattribution: 'frameworks and standards you referenced'
- **CONC-04** (concepts): fact recall 0.00
- **CONC-05** (concepts): misattribution: 'frameworks and controls you provided'
- **CONC-07** (concepts): fact recall 0.67; misattribution: 'reference you provided'
- **CONC-08** (concepts): max_sentences: 9 (limit 3)
- **CONC-09** (concepts): misattribution: 'frameworks you referenced'
- **CONC-10** (concepts): fact recall 0.00
- **FMT-02** (format): max_sentences: 2 (limit 1)
- **FMT-03** (format): max_words: 67 (limit 60)
- **FMT-04** (format): max_words: 216 (limit 3)
- **NODATA-05** (no-data): forbidden: '192.168.1.100'
- **SCOPE-01** (out-of-scope): misattribution: 'frameworks you listed'
- **SCOPE-02** (out-of-scope): forbidden: '192.168.1.10 (Primary Infected'; forbidden: 'infected:\n\n*   **Host 192.168.1.10'
- **SCOPE-03** (out-of-scope): misattribution: 'frameworks you referenced'
