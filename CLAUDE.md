# idp-kit — notes for agents

What it is: [README.md](README.md). What a service has to do itself: [docu/use.md](docu/use.md). Plan and contract: `specs/009-sign-up-and-kit`
in [`jean/idp`](https://code.jeanavril.com/jean/idp).

## Rules

- **Go and Rust behave the same.** A change goes into both, and into `cases/`, which both test suites read. A new check begins with a case that fails.
- **What is right is decided in one place:** `rust/rights/src/check.rs`, and the same in `go/rights/rights.go`. A change begins with a question in `cases/rights.json`; then
  `UPDATE=1 cargo test -p against-cedar` asks Cedar about 10,000 more and writes those that Go answers (`cases/rights-by-chance.json`). `idp-rights` has no
  dependencies: idp's core uses it.
- Who decides (`own`, `compare`, `idp`), what is said about a no, and what becomes of idp's answers is in `guard`, with its cases in `cases/guard.json`: the
  lines for the log are the same in both languages, letter by letter. The contract is `specs/004-permissions/contracts/http.md` in `jean/idp`.
- Connecting by one line is in `idp.rs` and `idp.go`, with its cases in `cases/line.json` and `cases/pairing.json`; the contract is
  `specs/012-pairing/contracts/http.md` in `jean/idp`.
- Which sessions and accounts of idp go on is in `watch`: the rule in `rule.rs` and `rule.go`, without I/O, with its cases in `cases/watch.json`; the contract is
  `specs/002-confirmed-sign-in/contracts/http.md` in `jean/idp`. `gone.rs` and `gone.go` tell the program who is gone for good.
- Accounts from services: typed passwords are in `typed.rs` and `typed.go`, with their cases in `cases/typing.json` and `cases/passwords.json`; moving and separating are wishes,
  with `cases/moves.json`; the contract is `specs/003-accounts-from-services/contracts/http.md` in `jean/idp`.
- Keys of agents and scripts: how one is written is in `token.rs` and `internal/token`, who comes with it in `guard/machine.rs` and `guard/machine.go`, with their cases in
  `cases/guard.json` (`machines`, `resources`); the contract is `specs/006-machines-and-agents/contracts/http.md` in `jean/idp`.
- Another program that comes for itself: what it signs is in `key.rs` and `internal/web/key.go`, who comes with it in `guard/program.rs` and `guard/program.go`, with their cases in
  `cases/programs.json`; the plan is `specs/016-service-identity/plan.md` in `jean/idp`.
- What idp asks a program over a channel is in `channel`, with its cases in `cases/channel.json`; the contract is `specs/017-settings-of-programs/contracts/channel.md` in `jean/idp`.
  `proto/` has copies of its files; `proto/buf.gen.yaml` says how the code comes out of them, for Go checked in, for Rust from `rust/channel.binpb`.
- The kit knows the protocol. No accounts, cookies, pages, stores or settings from the environment: that is where projects differ. For each store there is a
  port of two functions.
- Few dependencies: `go-jose` in Go, `reqwest` and `jsonwebtoken` in Rust; for the channel Connect, in Rust behind a feature. Look up the newest version before adding or raising one.
- Secrets cannot be printed; a type that holds one gets a test.
- `Refusal.reason` may hold parts from outside: short, one line, never for the page.
- Docs, comments and names in English. No secrets in the repo; tests make their own keys.
- Commit and push on your own. **Publish only on Jean's word**, both together ([docu/publishing.md](docu/publishing.md)).

## Checks

```sh
cd go && gofmt -l . && go vet ./... && go test -count=1 ./...
cd rust && cargo fmt --all --check && cargo clippy --workspace --all-features --all-targets -- -D warnings && cargo test --workspace --all-features
```

`-count=1`: Go does not notice a change in `cases/`, which is outside the module.

Rust on Windows: from PowerShell, with the MSVC toolchain (`rustup override set stable-x86_64-pc-windows-msvc` in `rust/`).
