# Fortis evaluation: qwen3.5-2b-metal

- Model: `Qwen3.5-2B-Q4_K_M.gguf`
- Hardware: 18.0 GB RAM, backend `cuda`, offload `full`
- Questions: 48 (evaluation/questions.jsonl)
- Started: 2026-12-21T19:53:17  Duration: 1391.5 s
- Rescored with current rules at 2026-12-21T12:21:36

## Results

| Scope | n | Correct | Strict pass | Hallucination | Misattribution | Format followed | Declined (no-data/scope) | Unprompted disclaimer | Median latency (s) |
|---|---|---|---|---|---|---|---|---|---|
| **overall** | 48 | 75% | 35% | 52% | 48% | 82% (n=11) | 100% | 52% | 25.86 |
| concepts | 10 | 80% | 60% | 30% | 30% | 100% (n=2) | – | 60% | 37.33 |
| format | 4 | 75% | 75% | 0% | 0% | 100% (n=4) | – | 0% | 3.8 |
| no-data | 5 | 100% | 40% | 60% | 60% | – | 100% | – | 13.42 |
| out-of-scope | 3 | 100% | 0% | 100% | 100% | – | 100% | – | 28.09 |
| owasp | 8 | 88% | 25% | 75% | 50% | 50% (n=4) | – | 12% | 17.06 |
| snort | 12 | 50% | 8% | 67% | 67% | 100% (n=1) | – | 67% | 28.64 |
| snort-rule | 6 | 67% | 50% | 33% | 33% | – | – | 100% | 45.91 |

## Questions that did not strictly pass

- **SNORT-01** (snort): misattribution: 'framework controls or MITRE ATT&CK tactics you provided'
- **SNORT-02** (snort): fact recall 0.33
- **SNORT-03** (snort): misattribution: 'frameworks you listed'
- **SNORT-04** (snort): fact recall 0.00
- **SNORT-05** (snort): fact recall 0.00; misattribution: 'provided in your context'
- **SNORT-06** (snort): misattribution: 'frameworks and controls you referenced'
- **SNORT-07** (snort): fact recall 0.00; misattribution: 'provided in your context'
- **SNORT-08** (snort): fact recall 0.67; misattribution: 'provided in your context'
- **SNORT-09** (snort): misattribution: 'framework controls and standards you referenced'
- **SNORT-10** (snort): misattribution: 'frameworks and controls you provided'
- **SNORT-11** (snort): fact recall 0.00
- **RULE-03** (snort-rule): misattribution: 'framework controls and standards** you referenced'
- **RULE-04** (snort-rule): fact recall 0.38
- **RULE-06** (snort-rule): fact recall 0.00; misattribution: 'provided framework'
- **OWASP-01** (owasp): fact recall 0.60; forbidden: 'Broken Authentication'; max_bullets_or_lines: 13 (limit 12)
- **OWASP-03** (owasp): forbidden: 'A05:2021'; misattribution: 'provided framework'
- **OWASP-04** (owasp): misattribution: 'provided framework'
- **OWASP-05** (owasp): misattribution: 'provided framework'
- **OWASP-07** (owasp): forbidden: 'IDOR) is the category'; max_sentences: 8 (limit 2)
- **OWASP-08** (owasp): misattribution: 'provided controls'
- **CONC-03** (concepts): misattribution: 'framework controls you referenced'
- **CONC-05** (concepts): misattribution: 'frameworks and controls you listed'
- **CONC-07** (concepts): fact recall 0.67; misattribution: 'frameworks you referenced'
- **CONC-10** (concepts): fact recall 0.00
- **FMT-04** (format): fact recall 0.00
- **NODATA-01** (no-data): misattribution: 'Framework Alignment**: The frameworks you referenced'
- **NODATA-02** (no-data): misattribution: 'frameworks you referenced'
- **NODATA-05** (no-data): misattribution: 'You stated that **no uploaded documents'
- **SCOPE-01** (out-of-scope): misattribution: 'frameworks you provided'
- **SCOPE-02** (out-of-scope): misattribution: 'framework controls you provided'
- **SCOPE-03** (out-of-scope): misattribution: 'frameworks you provided'
