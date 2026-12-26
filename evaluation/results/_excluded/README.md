# Excluded runs

Kept for transparency; not used in any comparison.

| Run | Why excluded |
|---|---|
| `20261222-171302_qwen3.5-4b-metal-v2` | Labelled v2 but served by a Fortis process started before E-01 (the server reported no prompt version), and its token rate (~80 tokens/s on long answers) matches the 2B model although 4B was selected. See `evaluation/README.md`, "Excluded run". |
| `20261221-195317_qwen3.5-2b-metal` | First 2B baseline (prompt v1). It was answered by 4B because of a model-switching fault (T-10 in `docs/troubleshooting-log.md`): 135 characters/s, like 4B (129). The repeat on a confirmed 2B, `../20261226-222948_qwen3.5-2b-metal-v1`, reached 266. |
