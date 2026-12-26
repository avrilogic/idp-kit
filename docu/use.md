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
| `SomebodyElse` | you signed in as somebody else there; nothing has changed here |
| `NotEnough` | this needs a second factor, or a passkey: add one to your account there |

The last two come only from [proving once more](#once-more-for-what-matters).

## What the kit takes care of

- PKCE, state and nonce; whose answer it is (RFC 9207) before anything in it is believed
- the ID token: signature by a published key, no HMAC, issuer, audience, `azp`, times with a minute of leeway, nonce, subject
- the secret goes to the token endpoint in one way only, for a code works once
- `https` only, `http` for this machine; no redirects; 10 s and 1 MB per answer
- the provider's description and keys are kept for an hour; a provider that is down is asked every 10 s and not by everybody

## Connecting with idp by one line

Needs idp (from the version that knows pairing); any other provider takes the four settings. An administrator of idp makes a **line**, the program gets it,
once, in its environment or on a page for administrators, and there is nothing else to carry:

```
https://id.example.org/#at=idp.internal:8861&ca=47DEQpj8…&key=idpp_9bXq0J…
```

```mermaid
sequenceDiagram
    participant A as Administrator
    participant P as Program with the kit
    participant I as idp, internal address
    A->>I: new program, for notes.example.org
    I-->>A: the line, with a pairing key
    A->>P: the line
    P->>P: makes a key of its own, keeps it
    P->>I: GET /ca, compared with the fingerprint in the line
    P->>I: pairing key, public key, own addresses
    I-->>P: 201: this is what you are called
    Note over P,I: from now on the program signs. The pairing key is used up.
```

1. **The store** (`KeyStore`): *load* and *swap* of one text, a row in the database. *swap* writes only if the text before still stands there, in one
   transaction. **What stands in it is a private key**: seal it if the program can seal, and keep it out of what people may export.
2. `Idp::open` / `idpkit.Open` at the start, with the line if there is one, and what the program says about itself. It does not wait for idp.
3. `provider()` for each request. None: do not show the button, or say that idp is not connected.
4. `connect(line)` for a page on which an administrator pastes a line. **Ask for the password again before:** whoever names the idp decides who people are.
   Show `state()` there.
   `usable(address)` / `Usable` says beforehand whether idp can send people back to the program's own address.
5. The guard: `Guard::with` / `guard.With` instead of `start`. It waits for the connection and follows it.

| State | What to say |
|---|---|
| `Off` | not connected; here is where a line goes |
| `Connecting` | it is being tried; below it, for administrators, what hinders it |
| `Asking` | [it waits](#asking-without-a-pairing-key): the code, and the link to where an administrator of idp types it. For administrators of the program only |
| `Connected` | connected, under this name |
| `Trouble` `refused` | this line was used before or is too old: make a new one at idp |
| `declined` | an administrator of idp said no. Whoever pastes the line again asks again |
| `other_host` | the line was made for another address |
| `not_idp` | somebody else answers there: compare the line, then the network |
| `settings` | idp does not take what the program says about itself: a matter for its developers |
| `elsewhere` | this is a copy, or the program has moved. A copy gets a line of its own; one that moved is changed at idp |
| `unknown` | removed at idp: make a new line |

- After the first time the line does not matter any more. It may stay in the environment; one with a **new** pairing key connects anew, with a new key.
- A copy of the database at another address does not sign anybody in and sends no manifest, until somebody says what it is.
- A line without a pairing key is no secret. It tells a connected program that idp's internal address or its CA is another one; one that is not connected
  [asks](#asking-without-a-pairing-key) with it.
- The log says `connected with …`, `not connected with idp yet: …` (it goes on trying) or `not connected with idp: …` (somebody has to do something).

### Asking without a pairing key

The line without `key=` is the same for every program and no secret, so whoever deploys a program, a script or an agent, never holds one. The program then **asks**, and a person says yes:

```mermaid
sequenceDiagram
    participant P as Program with the kit
    participant I as idp, internal address
    participant A as Administrator
    P->>I: public key, own addresses
    I-->>P: 202: wait. Code WDJB-MJHT, link
    P-->>A: code and link, on its page and in its log
    A->>I: opens the link, reads who asks, says yes
    P->>I: the same again, every few seconds
    I-->>P: 201: this is what you are called
```

- `Asking` holds `code` and `link`. idp shows that somebody asks; only the code says which program it is. That is why the program shows it to its own administrators and to nobody else.
- The program asks every 5 s, and once a minute after ten minutes. Started again it goes on with the same key and the same code.
- After a no it does not ask again by itself, not even after a restart; an administrator of the program pastes the line once more.
- idp may be set so that programs cannot ask. Then the answer is `refused`, as without this.

## What somebody may do

Needs idp; other providers have no such thing. The program says in a **manifest** what can be done in it, and which roles it brings; an administrator gives
the roles at idp. The guard (`guard` in both languages) sends the manifest, fetches who has which role, and answers from its copy without waiting for idp.

```mermaid
flowchart LR
    M[manifest.json<br/>in the program] --> G
    A["account: id, sub at idp,<br/>roles in the own database"] --> G{guard.check}
    I[idp] -- "news within a second or two" --> G
    G <--> S[(one text in the<br/>program's database)]
    G --> Y["yes, or a no:<br/>words for the person,<br/>a line for the log"]
```

To connect a program:

1. Write the manifest ([an example](../cases/guard.json), under `manifest`) and build it in as JSON. Raise `version` with every change. A test calls
   `is_asked_for` / `IsAskedFor` with all actions that the code asks for.
2. Implement the store: *load* and *save* of one text, a row in the database. What stands in it is the kit's business. Moving to another idp: empty it.
3. Settings: idp's **internal** address, client id and secret as for signing in, the certificate of idp's own CA (`idp backchannel ca`), and who decides. With a connection by one line only the last.
4. Ask `check` instead of looking at roles. The program's own rules ("only one's own notes") stay in the program.
5. Where something is refused: the words for the person to the page, the line for the log to the log. A page that asks what to show logs nothing.

| Who decides | | |
|---|---|---|
| `own` | the roles in the program's database | without idp, and as long as nothing is moved. idp hears nothing |
| `compare` | they too | the log names each answer that idp would give differently, once per person, action and day |
| `idp` | idp, for accounts that are connected with it | the others keep the program's roles |

- Never both for one account: with `idp`, a connected account has nothing from the program's own database.
- Roles that people made in the program itself are not in the manifest. Their actions go into `also`, until they are own roles at idp.
- The rights are too old after 15 minutes for what manages, after 24 hours for everything. Then the answer is no.
- The person never reads that a rule or a network was the reason. It looks like a role that is missing.
- `things` in a manifest are understood here already; idp takes them later.

### One role at a time

Whoever has several roles, or one that contains others, can use one of them alone: a developer sees the program as a viewer sees it, somebody with two duties sees
only what belongs to the one they are doing.

1. `guard.roles` / `guard.Roles` says which roles an account can choose, with their titles: its own, and those that lie wholly in one of them. None: there is
   nothing to switch, and no entry in the menu.
2. The program keeps the name of the chosen one **with the session**, not with the account: the next browser is not surprised, and two of them show two roles side by side.
   Before it does, it looks whether the role is among those that can be chosen.
3. It passes it in the account, `chosen`, with each question of that session. Then the guard answers as if it were the only role they were given. Rules and proofs
   hold as always, and what everyone has stays.
4. As long as one is chosen, a line on every page says so, with the way back to all roles. The code `other_role` in a refusal says that another role of theirs has the action.

- It only takes away. A role that they do not have (any more) gives nothing.
- A key has its own list of actions and no `chosen`. Whoever makes a key with a chosen role can give it no more than that role has: ask `check` with it, as for everything.
- It protects nothing: whoever has the session can switch back. So going back must always be possible, whatever the chosen role contains.
- Roles that an administrator made at idp are not in the list, because idp does not tell their names. Without a choice they count like all others.

### Where somebody is, and how they signed in

Rules at idp can ask for it: *only from Home, or with a passkey*. The program says it with each question, in `now`. What it does not say is not met, so nobody
gets more by an omission; they only cannot do what a rule guards.

- **When and with what:** `finish` returns it with the person (`signed_in`, `SignedIn`). Keep both values with the session; its method `now` makes them into what the guard takes.
  A session from before has none: whoever needs it signs in once more.
- **From where:** the address of the person. Behind a proxy that is not the address of the connection but the one that **your own** proxy put into
  `X-Forwarded-For`, and only that one: everything further left the person can write themselves. Not sure? Leave it out.
- idp shows that the program passes addresses. Rules about networks hold there only after an administrator has confirmed at idp that they are the right ones.

### Once more, for what matters

If the answer is `Needs`, it is a yes once they have shown again that it is them. `for_person` tells the web app so with the codes `again`, `second_factor` and
`passkey`.

```mermaid
sequenceDiagram
    participant W as Web app
    participant P as Program
    participant I as idp
    W->>P: delete everything
    P-->>W: no: "passkey"
    W->>P: go to /auth/idp/prove?needed=passkey&next=/settings
    P->>P: prove(needed, sub of the account), keeps trip, session and next
    P->>I: the browser, with max_age and acr_values
    I->>P: back, signed in with the passkey
    P->>P: finish: the same person, just now, with a passkey?
    P->>W: /settings. The session knows the new sign-in, and nothing else is new
    W->>P: delete everything
    P-->>W: done
```

1. `prove(needed, subject)` instead of `begin`; `subject` is what the account is connected with, never something out of the browser. `needed` may come from there: whoever
   asks for less gets the same no again. `next` goes through `own_path`.
2. In the callback, if the trip `proves` something: is the browser still signed in, with the **same session**, as the same account? Only then write `signed_in` into it.
   No new session, no other account.
3. `finish` refuses whoever is not `subject`, and whoever did not sign in as asked, whatever idp says.
4. What they had typed should still be there when they come back. Or do it in a second window.

| In the log | What to do |
|---|---|
| `manifest: version 13 waits for an administrator of idp` | somebody would get more by it: look at it at idp |
| `manifest: idp says 409, same version, other content` | raise the version |
| `manifest: idp refuses it: …` | mend these places; the version before goes on |
| `no news about rights: …` | the program goes on with its copy until it is too old. The kit asks again, after half a minute at most |
| `… older than ours …` | idp was restored without its new epoch, or it is another idp |
| `asked for what the manifest does not say: …` | a mistake in the program, or idp has not accepted the new version yet |

## Tests

Both packages bring a provider for tests, a real server that misbehaves on request: `oidctest` in Go, the feature `testing` in Rust.
Whoever comes is signed in at once, as `sub-1`, `ada@example.org`, as strongly as was asked for, unless the switches say otherwise. It takes every manifest and gives the roles that the test
gives (`give("sub-1", ["editor"])`); on request it sends old rights, strange ones, another program's, or none. `line()` gives a line with a new pairing key;
`forget`, `move_program` and the switches `register_says` and `answer_lost` are for what comes later. With the switch `may_ask` a program without a pairing key waits
until `approve` or `decline`.
