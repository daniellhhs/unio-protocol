<!-- SPDX-License-Identifier: Apache-2.0 -->
# ADR 0003 — Toolchain de desenvolvimento no Windows: Rust GNU + WinLibs

| Campo | Valor |
|---|---|
| Status | Aceita |
| Data | 2026-12-09 |
| Relacionadas | US-005 |

## Contexto

A máquina de desenvolvimento é Windows sem Visual Studio Build Tools; o Docker Desktop/WSL estava instável. A toolchain MSVC exige as Build Tools (vários GB). Com a toolchain GNU, `getrandom` exige `dlltool.exe`, que o rustup não traz.

## Decisão

- Desenvolvimento local no Windows com `stable-x86_64-pc-windows-gnu` (rustup via `winget install Rustlang.Rustup`) e MinGW-w64 do **WinLibs** (`winget install BrechtSanders.WinLibs.POSIX.UCRT`) no `PATH`, que fornece `dlltool`, `gcc` e `ld`.
- A **CI no Ubuntu** continua sendo a referência; nada no código depende do sistema operacional.
- Em máquinas com pouca RAM, usar `CARGO_BUILD_JOBS=2`.

## Consequências

- `CONTRIBUTING.md` documenta o passo a passo.
- Nenhuma mudança no repositório foi necessária por fim de linha ou caminho: fmt, clippy, os 34 testes e os schemas passaram no Windows na primeira execução com a toolchain completa.
