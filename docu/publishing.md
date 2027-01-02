# Publishing

`idp-kit` and `idp-rights`, on which it rests, are in the registry of the Gitea at `code.jeanavril.com`, which answers everybody, without an account. They are not on crates.io.
They move together: same version, same day, and only on Jean's word. Releases: see the tags and [CHANGELOG.md](../CHANGELOG.md).

## Versions

[Semantic Versioning](https://semver.org), since 1.0.0. What a program relies on is the public API of both, the lines for the log,
and that a store reads what an earlier version has kept.

| | When |
|---|---|
| Major | a program has to change something to build or to run |
| Minor | something new; a program that ignores it goes on |
| Patch | only repairs |

Which idp a version needs is in the changelog. The kit's number and idp's are independent of each other.

## Fetching

`.cargo/config.toml` of the project:

```toml
[registries.gitea]
index = "sparse+https://code.jeanavril.com/api/packages/jean/cargo/"
```

```toml
[dependencies]
idp-kit = { version = "1", registry = "gitea" }
```

## Releasing

CI is green, `rust/Cargo.toml` has the version. The token needs `write:package`.

First `idp-rights`: `cargo publish -p idp-rights --registry gitea` in `rust/`, then the same with `-p idp-kit`; `CARGO_REGISTRIES_GITEA_TOKEN="Bearer …"` in the environment; on
Windows from PowerShell. Tag `vX.Y.Z`.

A version that is out is never changed; a mistake becomes the next one.

The module for Go was published up to 1.6.0 (`code.jeanavril.com/jean/idp-kit/go`, tags `go/v…`). Those versions stay in the registry.
