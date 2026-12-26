# Snort rule evaluation: qwen3.5-4b

- Model: `Qwen3.5-4B-Q4_K_M.gguf`
- Judge: Snort 2.9.20; every task has must-alert and must-not-alert traffic
- Note: First version of the assistant (commit 4903b51), before request checks and automatic repairs. This run was used to improve it.

## Development tasks (ST-)

| Variant | Gave a rule | Loads in Snort | Detects the attack | Correct (and no false alert) | Median time |
|---|---|---|---|---|---|
| Assistant off (plain chat) | 58% (14/24) | 17% (4/24) | 8% (2/24) | 4% (1/24) | 12.3 s |
| First draft only (new prompt, no checking) | 100% (24/24) | 71% (17/24) | 21% (5/24) | 21% (5/24) | – |
| Assistant on | 100% (24/24) | 88% (21/24) | 33% (8/24) | 29% (7/24) | 3.1 s |

Fortis labelled 21 of 24 rules as valid syntax; Snort refused 0 of those.

## Per task

| Task | off | on-first-draft | on |
|---|---|---|---|
| ST-01 | no rule given | does not load: Cannot check flow connection for ICMP traffic | detects, false alert |
| ST-02 | no rule given | loads, no detection | loads, no detection |
| ST-03 | no rule given | does not load: distance can't be used with itself, offset, or depth | correct |
| ST-04 | does not load: The depth (4) is less than the size of the content(11)! | loads, no detection | loads, no detection |
| ST-05 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | loads, no detection |
| ST-06 | no rule given | loads, no detection | loads, no detection |
| ST-07 | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Hexmode is not completed. | does not load: Hexmode is not completed. |
| ST-08 | no rule given | correct | correct |
| ST-09 | does not load: Bad protocol: $HOME_NET. | loads, no detection | loads, no detection |
| ST-10 | does not load: Bad protocol: $EXTERNAL_NET. | correct | correct |
| ST-11 | no rule given | correct | correct |
| ST-12 | does not load: Bad protocol: $EXTERNAL_NET. | does not load: Bad pattern length! | does not load: Bad pattern length! |
| ST-13 | does not load: bad TCP flag = "I" | loads, no detection | loads, no detection |
| ST-14 | detects, false alert | loads, no detection | loads, no detection |
| ST-15 | does not load: Bad protocol: $HOME_NET. | loads, no detection | loads, no detection |
| ST-16 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | loads, no detection |
| ST-17 | loads, no detection | correct | correct |
| ST-18 | no rule given | does not load: The depth (9) is less than the size of the content(10)! | correct |
| ST-19 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | loads, no detection |
| ST-20 | correct | correct | correct |
| ST-21 | loads, no detection | loads, no detection | loads, no detection |
| ST-22 | no rule given | loads, no detection | loads, no detection |
| ST-23 | no rule given | does not load: Unknown rule option: '!203.0.113.10'. | loads, no detection |
| ST-24 | no rule given | does not load: ***Rule--PortVar Parse error: (pos=5,error=not a number) | does not load: ***Rule--PortVar Parse error: (pos=5,error=not a number) |
