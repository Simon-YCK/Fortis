# Snort rule evaluation: qwen3.5-4b-v2

- Model: `Qwen3.5-4B-Q4_K_M.gguf`
- Judge: Snort 2.9.20; every task has must-alert and must-not-alert traffic

## Held-out tasks (SH-): the result

| Variant | Gave a rule | Loads in Snort | Detects the attack | Correct (and no false alert) | Median time |
|---|---|---|---|---|---|
| Assistant off (plain chat) | 40% (8/20) | 10% (2/20) | 10% (2/20) | 5% (1/20) | 10.4 s |
| First draft only (new prompt, no checking) | 100% (20/20) | 75% (15/20) | 40% (8/20) | 30% (6/20) | – |
| Assistant on | 100% (20/20) | 90% (18/20) | 80% (16/20) | 75% (15/20) | 3.2 s |

## Development tasks (ST-)

| Variant | Gave a rule | Loads in Snort | Detects the attack | Correct (and no false alert) | Median time |
|---|---|---|---|---|---|
| Assistant off (plain chat) | 58% (14/24) | 17% (4/24) | 8% (2/24) | 4% (1/24) | 11.4 s |
| First draft only (new prompt, no checking) | 100% (24/24) | 67% (16/24) | 21% (5/24) | 17% (4/24) | – |
| Assistant on | 100% (24/24) | 100% (24/24) | 100% (24/24) | 96% (23/24) | 3.1 s |

Fortis labelled 42 of 44 rules as valid syntax; Snort refused 0 of those.

## Per task

| Task | off | on-first-draft | on |
|---|---|---|---|
| ST-01 | no rule given | does not load: Cannot check flow connection for ICMP traffic | correct |
| ST-02 | no rule given | loads, no detection | correct |
| ST-03 | no rule given | does not load: within can't be used with itself, protected, offset, or depth | correct |
| ST-04 | does not load: The depth (4) is less than the size of the content(11)! | loads, no detection | correct |
| ST-05 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | correct |
| ST-06 | no rule given | loads, no detection | correct |
| ST-07 | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Hexmode is not completed. | correct |
| ST-08 | no rule given | loads, no detection | correct |
| ST-09 | does not load: Bad protocol: $HOME_NET. | loads, no detection | correct |
| ST-10 | does not load: Bad protocol: $EXTERNAL_NET. | correct | correct |
| ST-11 | no rule given | detects, false alert | correct |
| ST-12 | does not load: Bad protocol: $EXTERNAL_NET. | does not load: Bad pattern length! | correct |
| ST-13 | does not load: bad TCP flag = "I" | does not load: ICMP Options on non-ICMP rule | correct |
| ST-14 | detects, false alert | loads, no detection | correct |
| ST-15 | does not load: Bad protocol: $HOME_NET. | loads, no detection | correct |
| ST-16 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | correct |
| ST-17 | loads, no detection | correct | correct |
| ST-18 | no rule given | correct | correct |
| ST-19 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | correct |
| ST-20 | correct | correct | correct |
| ST-21 | loads, no detection | loads, no detection | correct |
| ST-22 | no rule given | does not load: Hexmode is not completed. | correct |
| ST-23 | no rule given | does not load: Unknown rule option: '!203.0.113.10'. | detects, false alert |
| ST-24 | no rule given | does not load: ***Rule--PortVar Parse error: (pos=5,error=not a number) | correct |
| SH-01 | no rule given | correct | correct |
| SH-02 | no rule given | loads, no detection | loads, no detection |
| SH-03 | does not load: Bad protocol: $HOME_NET. | loads, no detection | correct |
| SH-04 | detects, false alert | does not load: Cannot check flow connection for ICMP traffic | correct |
| SH-05 | no rule given | correct | correct |
| SH-06 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | loads, no detection |
| SH-07 | no rule given | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Content data needs to be enclosed in quotation marks (")! |
| SH-08 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | correct |
| SH-09 | no rule given | loads, no detection | correct |
| SH-10 | no rule given | loads, no detection | correct |
| SH-11 | no rule given | does not load: Hexmode is not completed. | does not load: Hexmode is not completed. |
| SH-12 | correct | does not load: Unknown rule option: 'pcase'. | correct |
| SH-13 | no rule given | does not load: The depth (1) is less than the size of the content(4)! | correct |
| SH-14 | does not load: Bad protocol: $HOME_NET. | correct | correct |
| SH-15 | does not load: 'http_method' does not take an argument | correct | correct |
| SH-16 | no rule given | detects, false alert | correct |
| SH-17 | no rule given | correct | correct |
| SH-18 | no rule given | correct | correct |
| SH-19 | no rule given | detects, false alert | detects, false alert |
| SH-20 | does not load: Bad protocol: $HOME_NET. | loads, no detection | correct |
