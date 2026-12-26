# Snort rule evaluation: qwen3.5-2b-v2

- Model: `Qwen3.5-2B-Q4_K_M.gguf`
- Judge: Snort 2.9.20; every task has must-alert and must-not-alert traffic

## Held-out tasks (SH-): the result

| Variant | Gave a rule | Loads in Snort | Detects the attack | Correct (and no false alert) | Median time |
|---|---|---|---|---|---|
| Assistant off (plain chat) | 35% (7/20) | 0% (0/20) | 0% (0/20) | 0% (0/20) | 7.6 s |
| First draft only (new prompt, no checking) | 100% (20/20) | 75% (15/20) | 25% (5/20) | 10% (2/20) | – |
| Assistant on | 100% (20/20) | 85% (17/20) | 50% (10/20) | 25% (5/20) | 1.4 s |

## Development tasks (ST-)

| Variant | Gave a rule | Loads in Snort | Detects the attack | Correct (and no false alert) | Median time |
|---|---|---|---|---|---|
| Assistant off (plain chat) | 33% (8/24) | 0% (0/24) | 0% (0/24) | 0% (0/24) | 8.7 s |
| First draft only (new prompt, no checking) | 100% (24/24) | 50% (12/24) | 17% (4/24) | 12% (3/24) | – |
| Assistant on | 100% (24/24) | 67% (16/24) | 54% (13/24) | 54% (13/24) | 1.5 s |

Fortis labelled 33 of 44 rules as valid syntax; Snort refused 0 of those.

## Per task

| Task | off | on-first-draft | on |
|---|---|---|---|
| ST-01 | no rule given | does not load: Cannot check flow connection for ICMP traffic | correct |
| ST-02 | does not load: Undefined variable in the string: $EXTERNAL_IP. | loads, no detection | correct |
| ST-03 | no rule given | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Content data needs to be enclosed in quotation marks (")! |
| ST-04 | no rule given | does not load: Hexmode is not completed. | correct |
| ST-05 | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Bad pattern length! | correct |
| ST-06 | no rule given | does not load: Hexmode is not completed. | does not load: Hexmode is not completed. |
| ST-07 | no rule given | loads, no detection | correct |
| ST-08 | no rule given | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Rule options must be enclosed in '(' and ')'. |
| ST-09 | no rule given | loads, no detection | correct |
| ST-10 | does not load: Rule options must be enclosed in '(' and ')'. | correct | correct |
| ST-11 | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Content data needs to be enclosed in quotation marks (")! |
| ST-12 | no rule given | does not load: ***Rule--PortVar Parse error: (pos=1,error=not a number) | does not load: ***Rule--PortVar Parse error: (pos=1,error=not a number) |
| ST-13 | no rule given | does not load: ***Rule--PortVar Parse error: (pos=1,error=not a number) | does not load: ***Rule--PortVar Parse error: (pos=1,error=not a number) |
| ST-14 | no rule given | does not load: What is this "I"(0x49) doing in your binary buffer?  Valid hex values only pleas | loads, no detection |
| ST-15 | does not load: Unable to process the IP address: 4444. | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Rule options must be enclosed in '(' and ')'. |
| ST-16 | no rule given | loads, no detection | correct |
| ST-17 | no rule given | loads, no detection | loads, no detection |
| ST-18 | no rule given | correct | correct |
| ST-19 | does not load: Rule options must be enclosed in '(' and ')'. | loads, no detection | correct |
| ST-20 | does not load: Unknown Flow Option: 'limit:10000' | correct | correct |
| ST-21 | no rule given | loads, no detection | correct |
| ST-22 | no rule given | loads, no detection | loads, no detection |
| ST-23 | no rule given | does not load: Port value missing in rule! | does not load: Port value missing in rule! |
| ST-24 | does not load: Rule options must be enclosed in '(' and ')'. | detects, false alert | correct |
| SH-01 | no rule given | loads, no detection | loads, no detection |
| SH-02 | no rule given | correct | correct |
| SH-03 | no rule given | loads, no detection | correct |
| SH-04 | no rule given | does not load: Cannot check flow connection for ICMP traffic | detects, false alert |
| SH-05 | no rule given | does not load: ***PortVar Lookup failed on '$HOME_NET'. | does not load: ***PortVar Lookup failed on '$HOME_NET'. |
| SH-06 | no rule given | loads, no detection | detects, false alert |
| SH-07 | does not load: Rule options must be enclosed in '(' and ')'. | does not load: unable to parse pcre regex "SYN\|RST" | does not load: unable to parse pcre regex "SYN\|RST" |
| SH-08 | no rule given | loads, no detection | loads, no detection |
| SH-09 | no rule given | loads, no detection | loads, no detection |
| SH-10 | no rule given | loads, no detection | correct |
| SH-11 | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Content data needs to be enclosed in quotation marks (")! |
| SH-12 | no rule given | loads, no detection | loads, no detection |
| SH-13 | no rule given | loads, no detection | detects, false alert |
| SH-14 | does not load: Unknown rule option: 'flag'. | loads, no detection | loads, no detection |
| SH-15 | does not load: Rule options must be enclosed in '(' and ')'. | detects, false alert | detects, false alert |
| SH-16 | does not load: Rule options must be enclosed in '(' and ')'. | does not load: Cannot check flow connection for ICMP traffic | correct |
| SH-17 | does not load: Unknown Flow Option: 'limit 10/sec' | detects, false alert | loads, no detection |
| SH-18 | no rule given | correct | correct |
| SH-19 | no rule given | detects, false alert | detects, false alert |
| SH-20 | does not load: Rule options must be enclosed in '(' and ')'. | loads, no detection | loads, no detection |
