# Agent Rules

## Fork Customizations

- Do not drop custom fork fields/behavior during merges or refactors.
- When upstream refactors code, carry fork-specific fields and their load/save/runtime/API wiring into the refactored structure/files.
- Before committing merge/refactor changes, compare touched config/client/filter paths against the fork baseline (e.g. `v1.0.9`) to confirm no custom fork fields were lost.
