# Connecting a service

The kit answers one question: who came back? What follows from it is up to the service. These rules come from six connections;
the starter template follows them all, so a new project has nothing to do.

## The rules

1. **A person is `issuer` and `subject`.** Never the address: it can change hands. Two people with the same address are two people.
2. **Same address, no takeover.** Somebody unknown whose address has an account here is told to sign in and link. The kit hands over an address only
   if the provider has confirmed it.
3. **The trip stays on this side**, in the database, found by the hash of a random cookie (`HttpOnly`, `Secure`, `SameSite=Lax`), for 15 minutes.
   Take it out before calling `finish`; it is good for one try. In memory it would end with every deployment.
4. **Linking needs the password here and `Again` there.** A stolen session must not open a second door.
   Afterwards look again whether the session that began it is still valid.
5. **Unlinking ends the other sessions**, and the last way in cannot be removed.
6. **Somebody unknown who pressed *Sign in* gets no account**, but a question: open one, or connect yours? Else people end up with two.
7. **Errors reach the page as a code**, the words are in the web app. `Refusal.reason` goes to the log, never to the page.
8. **The button leaves the web app** with `location.assign` or a plain link, never through a client-side router.
9. **The local sign-in stays**, for the day on which the provider is down.

## What to ask for

| `Wish` | When | Sent to a provider that announces it |
|---|---|---|
| `SignIn` | *Sign in* | nothing special: whoever is signed in there comes straight back |
| `SignUp` | *Sign up* | `prompt=create`: the page to open an account |
| `Again` | before linking | `prompt=login`: signs in anew |

To a provider that announces nothing, such as Google, all three send `prompt=select_account`.

## What can come back

| `Refusal.kind` | What to say |
|---|---|
| `Cancelled` | nothing happened |
| `Unavailable` | the provider does not answer; try again later or sign in another way |
| `Invalid` | that did not work; begin anew |

## What the kit takes care of

- PKCE, state and nonce; whose answer it is (RFC 9207) before anything in it is believed
- the ID token: signature by a published key, no HMAC, issuer, audience, `azp`, times with a minute of leeway, nonce, subject
- the secret goes to the token endpoint in one way only, for a code works once
- `https` only, `http` for this machine; no redirects; 10 s and 1 MB per answer
- the provider's description and keys are kept for an hour; a provider that is down is asked every 10 s and not by everybody

## Tests

Both packages bring a provider for tests, a real server that misbehaves on request: `oidctest` in Go, the feature `testing` in Rust.
Whoever comes is signed in at once, as `sub-1`, `ada@example.org`, unless the switches say otherwise.
