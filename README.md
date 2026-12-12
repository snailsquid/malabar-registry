# malabar-registry

> **Full documentation:** See the **[Malabar Wiki](https://github.com/snailsquid/malabar-core/wiki)** — especially **[Registry & Publishing](https://github.com/snailsquid/malabar-core/wiki/Registry-and-Publishing)** and **[Building a Plugin](https://github.com/snailsquid/malabar-core/wiki/Building-a-Plugin)**.

Official plugin marketplace index for [`malabar-core`](https://github.com/snailsquid/malabar-core).

`index.json` is a static catalog consumed directly by `malabar-core`'s `MarketplaceRegistry` via GitHub Raw:

```text
https://raw.githubusercontent.com/snailsquid/malabar-registry/main/index.json
```

## Using this registry

With `malabar-cli`:

```sh
cargo run --bin malabar-cli -- \
  --marketplace https://raw.githubusercontent.com/snailsquid/malabar-registry/main/index.json
```

In Rust with `malabar-core`:

```rust
use malabar_core::{IndexSource, MarketplaceRegistry};

let registry = MarketplaceRegistry::new(
    IndexSource::Url(
        "https://raw.githubusercontent.com/snailsquid/malabar-registry/main/index.json".into(),
    ),
    ".malabar-cache",
);
```

## Submitting or updating a plugin

1. Host your plugin (`plugin.json` + self-contained JS entry) in a public HTTPS GitHub repository.
2. Get the full 40-character commit SHA you want to publish (`git rev-parse HEAD`). Floating refs like `main` or tags are rejected.
3. Add or update your entry in `index.json` (set `"verified": false` for community submissions; maintainers promote reviewed plugins to `true`).
4. Validate locally before opening a PR:

```sh
python3 scripts/validate.py --fetch index.json
```

### Entry schema

```json
{
  "id": "my-plugin",
  "name": "My Plugin",
  "version": "1.0.0",
  "description": "Short summary shown in !market.",
  "repo_url": "https://github.com/owner/repo.git",
  "pinned_sha": "0123456789abcdef0123456789abcdef01234567",
  "subdir": "optional/relative/subdir",
  "categories": ["utility"],
  "verified": false
}
```

## License

MIT — see [`LICENSE`](LICENSE).
