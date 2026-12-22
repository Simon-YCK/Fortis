# Excluded runs

Kept for transparency; not used in any comparison.

| Run | Why excluded |
|---|---|
| `20261222-171302_qwen3.5-4b-metal-v2` | Labelled v2 but served by a Fortis process started before E-01 (the server reported no prompt version), and its token rate (~80 tokens/s on long answers) matches the 2B model although 4B was selected. See `evaluation/README.md`, "Excluded run". |
