# idp-kit

Signs people in, and up, with an OpenID Connect provider, in Go and in Rust. Made for
[idp](https://code.jeanavril.com/jean/idp), an identity provider of one's own, but any provider will do; Google is the other one in use.

With idp a program connects itself **by one line**, without a secret that anybody carries ([how](docu/use.md#connecting-with-idp-by-one-line)), and the kit
says **what somebody may do** in the program: by roles that are given at idp ([how](docu/use.md#what-somebody-may-do)). Whoever signs out there is **out here, too**, and a
sign-in counts only if idp confirms it ([how](docu/use.md#confirmed-a-second-leg-and-out-means-out)). And accounts can move to idp and back, with their password typed
in the program as before ([how](docu/use.md#accounts-that-idp-keeps)). Agents and scripts come with keys that people make at idp, and a program with MCP is connected there
([how](docu/use.md#keys-of-agents-and-scripts)). And one program can call another, with roles of its own and no password between them
([how](docu/use.md#another-program-that-comes-for-itself)). What a program tells people can be set at idp, beside that of all their others
([how](docu/use.md#what-it-tells-people-set-at-idp)).

For signing in, the kit is the protocol and nothing else: it finds the provider, says where to send the browser and, when it is back, who came.
Accounts, sessions, cookies, pages and the database are the service's.

```mermaid
sequenceDiagram
    participant S as Service
    participant K as idp-kit
    participant P as Provider
    S->>K: begin(sign in, sign up or again)
    K->>P: where are you? (once an hour)
    K-->>S: address for the browser, trip to keep
    Note over S,P: the person is at the provider
    S->>K: finish(trip, query)
    K->>P: code, secret, verifier
    P-->>K: ID token
    K-->>S: person, or why not
```

| | Package | How to |
|---|---|---|
| Go | `code.jeanavril.com/jean/idp-kit/go` | [go/README.md](go/README.md) |
| Rust | `idp-kit` | [rust/README.md](rust/README.md) |

Getting it, in Go:

```sh
export GOPROXY=https://code.jeanavril.com/api/packages/jean/go,https://proxy.golang.org,direct GONOSUMDB=code.jeanavril.com
go get code.jeanavril.com/jean/idp-kit/go@v1.2.0
```

In Rust, name the registry in `.cargo/config.toml`, then `cargo add idp-kit@1 --registry gitea`:

```toml
[registries.gitea]
index = "sparse+https://code.jeanavril.com/api/packages/jean/cargo/"
```

- [docu/use.md](docu/use.md): what the service has to do itself. **Read this before connecting one.**
- [CHANGELOG.md](CHANGELOG.md): what a version brings, and what has to be done for it
- [docu/publishing.md](docu/publishing.md): registries, releases
- `cases/`: what both have to refuse and to accept; both test suites read it

The code lives at [code.jeanavril.com/jean/idp-kit](https://code.jeanavril.com/jean/idp-kit). Found a hole? Please
[write to me](https://jeanavril.com/impressum) instead of opening an issue. The kit has been checked by its tests and by AI agents told to break it, not by people from outside.

MIT, see [LICENSE](LICENSE).
