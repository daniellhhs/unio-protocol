# Contributing

- **Protocol changes** go through an RFC in `spec/rfcs/`: copy the closest one, use the next free number, open a PR. Changing a cryptographic profile always means a new profile identifier, never an in-place edit.
- **Code changes** need tests that fail without the change. Before opening a PR:

  ```bash
  cargo fmt --all --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  python3 spec/scripts/validate_examples.py
  ```

- **Windows**: without Visual Studio Build Tools, use the GNU toolchain plus a MinGW-w64 `dlltool` (ADR 0003):

  ```powershell
  winget install Rustlang.Rustup
  rustup default stable-x86_64-pc-windows-gnu
  rustup component add rustfmt clippy
  winget install BrechtSanders.WinLibs.POSIX.UCRT   # then put its mingw64in on PATH
  ```

  On machines with little RAM, set `CARGO_BUILD_JOBS=2`. The Ubuntu CI is the reference.

- **Schemas**: when a schema changes, add or update a valid example in `spec/examples/v0.1/` and, for every new rule, a document in `spec/examples/v0.1/invalid/` that the rule rejects.
- **No new cryptography.** Compose published standards (RFC 0003 §2). New primitives need an RFC and a reference.
- **License**: every file carries `SPDX-License-Identifier: Apache-2.0`. By contributing you agree that your work is licensed under Apache-2.0.
