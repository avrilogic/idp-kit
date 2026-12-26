# Publishing

Both packages are in the registries of Jean's Gitea, reached under its public name, whose certificate everybody trusts. It answers in the home network only.
They move together: same version, same day, and only on Jean's word. Releases: see the tags.

A project whose code is for strangers cannot use the kit from there. Before the first one does, it goes to crates.io and GitHub.

## Fetching

**Go.** The variables are needed only to download; `go.sum` holds the checksum.

```sh
GOPROXY=https://code.jeanavril.com/api/packages/jean/go,https://proxy.golang.org,direct \
GONOSUMDB=code.jeanavril.com go get code.jeanavril.com/jean/idp-kit/go@v0.2.0
```

**Rust.** `.cargo/config.toml` of the project:

```toml
[registries.gitea]
index = "sparse+https://code.jeanavril.com/api/packages/jean/cargo/"
```

```toml
[dependencies]
idp-kit = { version = "0.2", registry = "gitea" }
```

## Releasing

CI is green, `rust/Cargo.toml` has the version. The token needs `write:package`.

| | |
|---|---|
| Go | zip of `go/` made with `CreateFromDir` of `golang.org/x/mod/zip`, `PUT` to `/api/packages/jean/go/upload`, tag `go/vX.Y.Z` |
| Rust | first `idp-rights`, on which the kit rests: `cargo publish -p idp-rights --registry gitea` in `rust/`, then the same with `-p idp-kit`; `CARGO_REGISTRIES_GITEA_TOKEN="Bearer …"` in the environment; on Windows from PowerShell |

A version that is out is never changed; a mistake becomes the next one.
