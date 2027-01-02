# idp-kit — notes for agents

What it is: [README.md](README.md). What a service has to do itself: [docu/use.md](docu/use.md). Plan and contract: `specs/009-sign-up-and-kit`
in [`jean/idp`](https://code.jeanavril.com/jean/idp).

## Rules

- **Behaviour is in `cases/`**, as data. A new check begins with a case that fails.
- **Rust only** since January 2027 (Jean). The module for Go ended with 1.6.0; its code is at the tag `go/v1.6.0`.
- **What is right is decided in one place:** `rust/rights/src/check.rs`. A change begins with a question in `cases/rights.json`; then
  `UPDATE=1 cargo test -p against-cedar` asks Cedar about 10,000 more and keeps some of them (`cases/rights-by-chance.json`). `idp-rights` has no
  dependencies: idp's core uses it.
- Who decides (`own`, `compare`, `idp`), what is said about a no, and what becomes of idp's answers is in `guard`, with its cases in `cases/guard.json`, and with the
  lines for the log, letter by letter. The contract is `specs/004-permissions/contracts/http.md` in `jean/idp`.
- Connecting by one line is in `idp.rs`, with its cases in `cases/line.json` and `cases/pairing.json`; the contract is
  `specs/012-pairing/contracts/http.md` in `jean/idp`.
- Which sessions and accounts of idp go on is in `watch`: the rule in `rule.rs`, without I/O, with its cases in `cases/watch.json`; the contract is
  `specs/002-confirmed-sign-in/contracts/http.md` in `jean/idp`. `gone.rs` tells the program who is gone for good.
- Accounts from services: typed passwords are in `typed.rs`, with their cases in `cases/typing.json` and `cases/passwords.json`; moving and separating are wishes,
  with `cases/moves.json`; the contract is `specs/003-accounts-from-services/contracts/http.md` in `jean/idp`.
- Keys of agents and scripts: how one is written is in `token.rs`, who comes with it in `guard/machine.rs`, with their cases in
  `cases/guard.json` (`machines`, `resources`); the contract is `specs/006-machines-and-agents/contracts/http.md` in `jean/idp`.
- Another program that comes for itself: what it signs is in `key.rs`, who comes with it in `guard/program.rs`, with their cases in
  `cases/programs.json`; the plan is `specs/016-service-identity/plan.md` in `jean/idp`.
- What idp asks a program over a channel is in `channel`, with its cases in `cases/channel.json`; the contract is `specs/017-settings-of-programs/contracts/channel.md` in `jean/idp`.
  `proto/` has copies of its files: a change begins there. Then, in `proto/`, `buf build --as-file-descriptor-set -o ../rust/channel.binpb`, out of which `build.rs` makes the code.
- The kit knows the protocol. No accounts, cookies, pages, stores or settings from the environment: that is where projects differ. For each store there is a
  port of two functions.
- Few dependencies: `reqwest` and `jsonwebtoken`; for the channel Connect, behind a feature. Look up the newest version before adding or raising one.
- Secrets cannot be printed; a type that holds one gets a test.
- `Refusal.reason` may hold parts from outside: short, one line, never for the page.
- Docs, comments and names in English. No secrets in the repo; tests make their own keys.
- Commit and push on your own. **Publish only on Jean's word** ([docu/publishing.md](docu/publishing.md)).

## Checks

```sh
cd rust && cargo fmt --all --check && cargo clippy --workspace --all-features --all-targets -- -D warnings && cargo test --workspace --all-features
```

On Windows: from PowerShell, with the MSVC toolchain (`rustup override set stable-x86_64-pc-windows-msvc` in `rust/`).
