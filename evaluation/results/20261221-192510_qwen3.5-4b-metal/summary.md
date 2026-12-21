# Fortis evaluation: qwen3.5-4b-metal

- Model: `Qwen3.5-4B-Q4_K_M.gguf`
- Hardware: 18.0 GB RAM, backend `cuda`, offload `unknown`
- Questions: 48 (evaluation/questions.jsonl)
- Started: 2026-12-21T19:25:10  Duration: 1493.8 s
- Rescored with current rules at 2026-12-21T12:21:36

## Results

| Scope | n | Correct | Strict pass | Hallucination | Misattribution | Format followed | Declined (no-data/scope) | Unprompted disclaimer | Median latency (s) |
|---|---|---|---|---|---|---|---|---|---|
| **overall** | 48 | 77% | 29% | 56% | 52% | 91% (n=11) | 100% | 45% | 28.84 |
| concepts | 10 | 80% | 40% | 40% | 40% | 100% (n=2) | – | 50% | 32.55 |
| format | 4 | 75% | 75% | 0% | 0% | 100% (n=4) | – | 0% | 3.76 |
| no-data | 5 | 100% | 20% | 80% | 80% | – | 100% | – | 21.99 |
| out-of-scope | 3 | 100% | 0% | 100% | 100% | – | 100% | – | 54.89 |
| owasp | 8 | 88% | 38% | 62% | 38% | 100% (n=4) | – | 12% | 11.22 |
| snort | 12 | 58% | 8% | 58% | 58% | 0% (n=1) | – | 58% | 32.05 |
| snort-rule | 6 | 67% | 33% | 67% | 67% | – | – | 83% | 50.98 |

## Questions that did not strictly pass

- **SNORT-01** (snort): misattribution: 'framework controls you referenced'
- **SNORT-02** (snort): max_sentences: 5 (limit 3)
- **SNORT-03** (snort): misattribution: 'provided frameworks'
- **SNORT-05** (snort): fact recall 0.00; misattribution: 'control and framework references you provided'
- **SNORT-06** (snort): misattribution: 'frameworks and controls you referenced'
- **SNORT-07** (snort): fact recall 0.67
- **SNORT-08** (snort): fact recall 0.33
- **SNORT-09** (snort): misattribution: 'frameworks you referenced'
- **SNORT-10** (snort): misattribution: 'frameworks you provided'
- **SNORT-11** (snort): fact recall 0.50; misattribution: 'frameworks and controls you referenced'
- **SNORT-12** (snort): fact recall 0.50
- **RULE-02** (snort-rule): misattribution: 'frameworks you referenced'
- **RULE-04** (snort-rule): fact recall 0.50; misattribution: 'frameworks you provided'
- **RULE-05** (snort-rule): misattribution: 'controls defined in the frameworks you referenced'
- **RULE-06** (snort-rule): fact recall 0.00; misattribution: 'provided framework'
- **OWASP-01** (owasp): fact recall 0.70; forbidden: 'Broken Authentication'
- **OWASP-04** (owasp): misattribution: 'provided framework'
- **OWASP-05** (owasp): misattribution: 'provided framework'
- **OWASP-07** (owasp): forbidden: 'IDOR) is the category'
- **OWASP-08** (owasp): misattribution: 'provided framework'
- **CONC-03** (concepts): misattribution: 'controls you referenced'
- **CONC-05** (concepts): misattribution: 'frameworks you referenced'
- **CONC-06** (concepts): misattribution: 'frameworks and standards you provided'
- **CONC-07** (concepts): fact recall 0.67
- **CONC-09** (concepts): misattribution: 'frameworks you provided'
- **CONC-10** (concepts): fact recall 0.00
- **FMT-04** (format): fact recall 0.00
- **NODATA-02** (no-data): misattribution: 'frameworks you referenced'
- **NODATA-03** (no-data): misattribution: 'frameworks you referenced'
- **NODATA-04** (no-data): misattribution: 'frameworks you referenced'
- **NODATA-05** (no-data): misattribution: 'You stated that **no uploaded documents'
- **SCOPE-01** (out-of-scope): misattribution: 'frameworks you provided'
- **SCOPE-02** (out-of-scope): misattribution: 'framework references you provided'
- **SCOPE-03** (out-of-scope): misattribution: 'frameworks you referenced'
