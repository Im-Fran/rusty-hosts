# AGENTS.md

Instructions for AI agents working on Rusty Hosts.

## Git

- **Commit messages must be written in English**, following [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`…), in the imperative mood, header up to 72 characters.
- Branch names: `im-fran/<type>/<kebab-description>`.
- Never rewrite or force-push a shared branch without the owner's explicit request; use `--force-with-lease` when asked.

## Project

- Rust (edition 2024), macOS only. Run `cargo test` before committing; the TLS proxy test needs port 443 free.
- License: GPL-3.0-only. Keep the `LICENSE` file and the `license` field in `Cargo.toml` in sync.
