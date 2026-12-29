# Publishing

Both packages are in the registries of the Gitea at `code.jeanavril.com`, which answer everybody, without an account. They are not on crates.io.
They move together: same version, same day, and only on Jean's word. Releases: see the tags and [CHANGELOG.md](../CHANGELOG.md).

## Versions

[Semantic Versioning](https://semver.org), since 1.0.0. What a program relies on is the public API of both packages, the lines for the log (they are the same in both languages),
and that a store reads what an earlier version has kept.

| | When |
|---|---|
| Major | a program has to change something to build or to run |
| Minor | something new; a program that ignores it goes on |
| Patch | only repairs |

Which idp a version needs is in the changelog. The kit's number and idp's are independent of each other.

## Fetching

**Go.** The variables are needed only to download; `go.sum` holds the checksum.

```sh
GOPROXY=https://code.jeanavril.com/api/packages/jean/go,https://proxy.golang.org,direct \
GONOSUMDB=code.jeanavril.com go get code.jeanavril.com/jean/idp-kit/go@v1.5.0
```

**Rust.** `.cargo/config.toml` of the project:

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

| | |
|---|---|
| Go | zip of `go/` made with `CreateFromDir` of `golang.org/x/mod/zip`, `PUT` to `/api/packages/jean/go/upload`, tag `go/vX.Y.Z` |
| Rust | first `idp-rights`, on which the kit rests: `cargo publish -p idp-rights --registry gitea` in `rust/`, then the same with `-p idp-kit`; `CARGO_REGISTRIES_GITEA_TOKEN="Bearer …"` in the environment; on Windows from PowerShell |

A version that is out is never changed; a mistake becomes the next one.
