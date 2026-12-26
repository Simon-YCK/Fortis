# Snort rule evaluation: qwen3.5-4b-repeat

- Model: `Qwen3.5-4B-Q4_K_M.gguf`
- Judge: Snort 2.9.20; every task has must-alert and must-not-alert traffic
- Note: Meant for 2B, but the engine still had 4B loaded for the whole run (T-10), so this is a second 4B run of the first version.

## Development tasks (ST-)

| Variant | Gave a rule | Loads in Snort | Detects the attack | Correct (and no false alert) | Median time |
|---|---|---|---|---|---|
| Assistant off (plain chat) | 67% (16/24) | 12% (3/24) | 4% (1/24) | 4% (1/24) | 15.6 s |
| First draft only (new prompt, no checking) | 100% (24/24) | 75% (18/24) | 17% (4/24) | 12% (3/24) | – |
| Assistant on | 100% (24/24) | 88% (21/24) | 25% (6/24) | 17% (4/24) | 3.3 s |

Fortis labelled 21 of 24 rules as valid syntax; Snort refused 0 of those.

## Per task

| Task | off | on-first-draft | on |
|---|---|---|---|
| ST-01 | does not load: Bad protocol: $EXTERNAL_NET. | does not load: Cannot check flow connection for ICMP traffic | detects, false alert |
| ST-02 | no rule given | loads, no detection | loads, no detection |
| ST-03 | no rule given | does not load: within can't be used with itself, protected, offset, or depth | correct |
| ST-04 | does not load: The depth (4) is less than the size of the content(11)! | does not load: The depth (22) is less than the size of the content(24)! | loads, no detection |
| ST-05 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | loads, no detection |
| ST-06 | no rule given | loads, no detection | loads, no detection |
| ST-07 | loads, no detection | does not load: Hexmode is not completed. | does not load: Hexmode is not completed. |
| ST-08 | no rule given | loads, no detection | loads, no detection |
| ST-09 | does not load: Bad protocol: $HOME_NET. | loads, no detection | loads, no detection |
| ST-10 | no rule given | correct | correct |
| ST-11 | no rule given | detects, false alert | detects, false alert |
| ST-12 | does not load: Unknown rule option: 'tcp.flags'. | does not load: Bad pattern length! | does not load: Bad pattern length! |
| ST-13 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | loads, no detection |
| ST-14 | does not load: Bad protocol: $HOME_NET. | loads, no detection | loads, no detection |
| ST-15 | does not load: Bad protocol: $HOME_NET. | loads, no detection | loads, no detection |
| ST-16 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | loads, no detection |
| ST-17 | does not load: Bad escape sequence starting with "\.". | correct | correct |
| ST-18 | does not load: Undefined variable in the string: $TARGET_IP. | loads, no detection | loads, no detection |
| ST-19 | does not load: Bad protocol: $EXTERNAL_NET. | loads, no detection | loads, no detection |
| ST-20 | correct | correct | correct |
| ST-21 | no rule given | loads, no detection | loads, no detection |
| ST-22 | loads, no detection | loads, no detection | loads, no detection |
| ST-23 | does not load: Invalid argument to 'sid' rule option: 1000000:1000001.  Must be a positive inte | loads, no detection | loads, no detection |
| ST-24 | no rule given | does not load: ***Rule--PortVar Parse error: (pos=5,error=not a number) | does not load: ***Rule--PortVar Parse error: (pos=5,error=not a number) |
