# Forktail Doctor

A local-first Rust library and CLI for inspecting project metadata. The initial build lists recognized manifest files in a single directory and checks for a Git marker. It does not assess vulnerabilities or assign a health score.

## Quick start

Install stable Rust with Cargo, then run these commands from the workspace root.

```sh
cargo run --locked -- inspect .
cargo run --locked -- inspect ../forktail
cargo run --locked -- --help
```

Use a specific subdirectory for nested projects, such as `../forktail/src-tauri`. The CLI does not recurse, execute project scripts, read manifest contents or send data over the network.

Exit codes are 0 for completed inspection, 1 for filesystem errors and 2 for invalid arguments. A successful inspection makes no security guarantees.

## Development

- [doctor-core](crates/doctor-core) exposes the reusable inspection API.
- [doctor-cli](crates/doctor-cli) builds the `forktail-doctor` executable.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
```

The workspace currently uses only the Rust standard library. CI runs on Linux, macOS and Windows.

## License

[Apache License 2.0](LICENSE)
