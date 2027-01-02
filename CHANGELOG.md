# Changelog

What each version of idp-kit brings. What the numbers mean: [docu/publishing.md](docu/publishing.md#versions).

## Unreleased

- **No more Go.** 1.6.0 is the last version of the module for Go. It goes on working and can still be fetched, and its code is at the tag `go/v1.6.0`, but nobody looks after it any more.
  For Rust nothing changes

## 1.6.0 — 2026-12-31

Nothing to do for whoever comes from 1.5.

- **What phones and browsers show can be set at idp**, for programs that show their news there by themselves: `Notifications::devices` and `choose_push` in Rust, the interface
  `channel.WithDevices` in Go ([how](docu/use.md#what-it-tells-people-set-at-idp)). Without them everything is as before, and so it is with an idp that does not know them yet

## 1.5.0 — 2026-12-30

Nothing to do for whoever comes from 1.4.

- **Gone for good:** a program is told when somebody's account at idp is deleted for good, and can empty what it has of them: `watch::Program::gone` / `watch.Program.Gone`. It is told again until that has worked.
  Whoever was deleted earlier is told as well ([how](docu/use.md#gone-for-good))

## 1.4.0 — 2026-12-29

Nothing to do for whoever comes from 1.3.

- **A channel without a line:** a program whose address, client id and secret for idp stand in its settings can keep one as well: `channel.Start` / `Channel::start`, as with the guard and
  the watch ([how](docu/use.md#what-it-tells-people-set-at-idp))

## 1.3.0 — 2026-12-29

Nothing to do for whoever comes from 1.2, unless a program builds a `Person` or `Claims` of its own in Rust: they have one field more.

- **What a program tells people can be set at idp:** the program keeps a channel open, and idp asks over it when somebody looks at the page with all their programs. The settings and the
  rules stay in the program ([how](docu/use.md#what-it-tells-people-set-at-idp)). Package `channel` in Go, feature `channel` in Rust. Needs an idp with channels, and is quiet with an older one
- **The language that somebody reads**, if they told idp: `language` / `Language` in the person and in the claims of the watch

## 1.2.0 — 2026-12-28

Nothing to do for whoever comes from 1.1.

- **Programs that come for themselves:** one program calls another with a proof that it signs with its own key, and has the roles there that it was given at idp. Nobody
  makes a password or a key for it ([how](docu/use.md#another-program-that-comes-for-itself)). Needs an idp that gives bundles in format 3, and changes nothing until a
  program says `takes_programs()` / `TakesPrograms()`
- In `idp-rights`: `Rights::for_program`

## 1.1.0 — 2026-12-27

Nothing to do for whoever comes from 1.0.

- **Providers that strangers name:** `Provider::public` / `idpkit.NewPublic`, for a program in which each customer enters a provider of their own. Whatever
  they enter, the program goes to public addresses only ([how](docu/use.md#a-provider-that-a-stranger-names))

## 1.0.0 — 2026-12-27

The first version whose public API is a promise. Nothing to do for whoever comes from 0.6.

- **Signing in and up** with any OpenID Connect provider: PKCE, state, nonce, and an ID token that is checked in one place
- **Connecting with idp by one line:** the program makes its own key; nobody carries a secret. Or it asks, shows a code, and somebody at idp says yes
- **What somebody may do:** roles given at idp, asked in the program, with an answer to "why not?". It goes on answering while idp is away
- **Out means out:** a sign-in counts once idp has announced it, and ends here when it ends there
- **Accounts that idp keeps:** the password typed in the program as before, and moving an account to idp and back
- **Keys of agents and scripts,** and programs with MCP

Needs idp 1.0.0 for all but the first. Any other provider, such as Google, does for signing in.

## 0.1.0 to 0.6.0 — 2026-12-25 and 2026-12-26

Built step by step, in use in the author's own programs. There is no list for them.
