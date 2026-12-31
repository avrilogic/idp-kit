# Connecting a service

The kit answers one question: who came back? What follows from it is up to the service. These rules come from connecting
six services, each with accounts of its own.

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
| `Move`, `ToMove` | [an account moves to idp](#moving-an-account-to-idp) | `idp_purpose=move`, pushed by the program itself |
| `Separate`, `ToSeparate` | [and back](#separating-it-again) | `idp_purpose=separate`, the same way |

To a provider that announces nothing, such as Google, the first three send `prompt=select_account`.

Each of them can carry an address that the sign-in page fills in: `Wish::SignIn.hint("ada@example.org")`, `idpkit.SignIn.Hint("ada@example.org")` (`login_hint`).
It is a help for typing and proves nothing: whoever comes back is `subject`, not that address. So use it where the person has just typed the address, or for the account
that is signed in here.

## What can come back

| `Refusal.kind` | What to say |
|---|---|
| `Cancelled` | nothing happened |
| `Unavailable` | the provider does not answer; try again later or sign in another way |
| `Invalid` | that did not work; begin anew |
| `SomebodyElse` | you signed in as somebody else there; nothing has changed here |
| `NotEnough` | this needs a second factor, or a passkey: add one to your account there |
| `Unconfirmed` | the identity service has not confirmed this sign-in; try again |
| `Wrong` | the address or the password is wrong. Never which of the two |
| `SlowDown` | too many attempts; try again later, or sign in at the identity service |
| `NotAllowed` | not here: offer the button that leads to the identity service. For administrators: idp does not allow it to this program, or is too old for it |
| `Weak` | what is in `Refusal.tell`: idp's own sentence. Show it as text, not as HTML. If there is none: this password is too easy to guess |
| `NoSession` | sign in again |

`NotEnough` comes only from [proving once more](#once-more-for-what-matters), `SomebodyElse` from there and from [separating](#separating-it-again), `Unconfirmed` only from
[the second leg](#confirmed-a-second-leg-and-out-means-out). The last five belong to [accounts that idp keeps](#accounts-that-idp-keeps); `NotAllowed` can also come from `begin`.

## What the kit takes care of

- PKCE, state and nonce; whose answer it is (RFC 9207) before anything in it is believed
- the ID token: signature by a published key, no HMAC, issuer, audience, `azp`, times with a minute of leeway, nonce, subject
- the secret goes to the token endpoint in one way only, for a code works once
- `https` only, `http` for this machine; no redirects; 10 s and 1 MB per answer
- the provider's description and keys are kept for an hour; a provider that is down is asked every 10 s and not by everybody

## A provider that a stranger names

In a program with many customers the administrator of each may enter a provider of their own: issuer, client id, secret. The program then sends requests to where
a stranger wants. `Provider::public(settings)` in Rust and `idpkit.NewPublic(settings)` in Go are `new` for that case; everything after it is the same.

- **Only public addresses are asked,** for the description and for everything that it names: token endpoint, keys, pushed requests. Out are private networks, this
  machine, link-local (there the clouds keep their data service), CGNAT, and IPv4 dressed as IPv6
- **Looked at is the address of the connection itself,** not one from before. A name that says something else a moment later gains nothing
- The issuer needs `https` and a name; an address in its place is `Wrong` at once. A proxy from the environment is not used
- What is refused later is `Unavailable`, and `Refusal.reason` says *no public address*. The reason is for the log: on the page it would tell a stranger which names lead inside

What stays with the program:

- **A public address of your own is public, too.** Something that opens because a request comes from your own network should ask for more than that
- **People belong to the customer who entered the provider.** Whoever runs it can say anything about anybody, any subject and any address: never look for an account
  of another customer by what comes back, and never trust its `email` outside
- **Each provider gets a way back of its own,** such as `/auth/callback/<customer>`, and only a trip that began with this provider counts there. With one address for all, a
  provider can send people on to another one; the code of that one comes back, and the program would carry it to the first. The kit notices only if the other one says whose
  answer it is, and not every provider does ([RFC 9700, 4.4](https://www.rfc-editor.org/rfc/rfc9700#section-4.4))
- Keep the secret sealed, never show it again, and ask for it anew when the issuer changes: else it goes to whoever is named next

In tests, a provider of `testing` / `oidctest` that runs in the same program is let through, and nothing else on the machine.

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
3. `provider()` for each request. None: do not show the button, or say that idp is not connected. `provider.host()` / `Host` is what the button names: *Sign in with id.example.org*.
4. `connect(line)` for a page on which an administrator pastes a line. **Ask for the password again before:** whoever names the idp decides who people are.
   Show `state()` there. An error of `connect` is a line that cannot be read, or the store: `Wrong::line` / `*idpkit.WrongLine` says which part of the line is wrong, for the page.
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
- A program that came to its connection in another way, such as a part of another program, passes it itself: `Idp::known` / `idpkit.Known` with issuer, address, client id, private key and CA.
  Nothing is kept then. `connection()` / `Connection` gives what stands now, for a part of the program that has to sign as well. **It holds the private key.**
- If idp has several addresses under its internal name, one that is silent costs 2 s, and then the next one is tried.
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

## Confirmed: a second leg, and out means out

Needs idp (from the version that tells programs of sessions). With the watch (`watch` in both languages) a valid signature alone signs nobody in: idp also has to
**announce** the sign-in to the program itself, over a connection that the program opened. And whoever is signed out at idp, or whose account is closed there,
is out here within a second or two, instead of when the session of the program ends.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Program with the kit
    participant I as idp, internal address
    P->>I: what is new? (one question waits all the time)
    B->>I: signs in
    I-->>P: announced: this sign-in, this session, this person
    I->>B: back, with a code
    B->>P: callback
    P->>I: finish: the code for an ID token
    P->>P: confirm: is it what was announced?
    P-->>B: signed in
    Note over B,I: later, at idp: "end all sessions"
    I-->>P: this session is over
    P-->>B: signed out, streams closed
```

To connect a program that signs in with idp already:

1. **The store** (`KeyStore`): *load* and *swap* of one text, as for the connection, but **a second row**. It holds names and addresses of people and no secret.
   Several processes of a program share it, four at most; each looks into it once a second.
2. `Watch::with` / `watch.With` at the start, beside the guard. It does not wait for idp. Without a connection by one line `start` takes idp's public and its internal
   address, client id and secret, and the certificate of idp's own CA.
3. **In the callback**, after `finish` and before anything else happens: `confirm(trip, person)`. It waits up to 5 s; mostly the announcement is there already. An
   error is a `Refusal`: no session begins, whatever `finish` said. For a trip of [`prove`](#once-more-for-what-matters) the same.
4. Keep `person.session` **with the session** of the program. After proving once more it is another one: write the new one into the session, and `forget` the old one.
5. **At each request** of such a session: `session(sid)`, before anything is answered. It looks into the memory of the program and not at idp.
6. **What stays open**, such as a WebSocket or a stream of events: wait for `session_ends` / `SessionEnds` beside it, and close it then.
7. **API keys of the program's own** that belong to somebody with an account at idp: `account(sub)` at each request, `account_ends` / `AccountEnds` for what stays open.
   For [keys of idp](#keys-of-agents-and-scripts) the guard has looked already.
   The same for a session that began with the program's own password, if the account is connected with idp.
8. **Signing out here:** `forget(sid)`, and delete the session. idp ends its own when they compare next, a day later at most. Whoever wants to sign out there at once still
   sends the browser to idp.
9. The watch also asks what [the program knows itself](#what-the-program-tells-idp). To begin with, nothing: `()` / `watch.Program{}`.

| `session`, `account` | What to do |
|---|---|
| `Goes` | go on. If it is not `sensitive`, idp was not heard for a quarter of an hour: refuse what administrators do, and say on the page that idp cannot be reached |
| `Rests` | answer *503*, and **keep** the session and the key. idp was not heard for more than a day, or not yet for this account. It goes on by itself |
| `Over` | delete the session. They sign in again |
| `Closed` | the account is closed at idp, or may not use this program any more. Refuse, and keep what belongs to it: that can change. Whether it is for good, [the program is told](#gone-for-good) |

How much goes on without idp depends on when it was heard last:

| Heard | New sign-ins | Sessions and keys | What is sensitive |
|---|---|---|---|
| up to 1 min ago | yes | yes | yes |
| up to 15 min | no: `Unavailable` | yes | yes |
| up to 24 h | no | yes | no |
| longer ago | no | they rest | no |

- **Sessions from before** the watch have no `sid`. Ask `account(sub)` for them until they end, or end them once.
- **After a start** the program goes on with what was kept, and compares with idp at once. What ended in between is over a moment later; if the program was away
  for more than a day, nothing goes on before that.
- `account` rests at first for somebody whom the watch does not know yet. idp is asked at once.
- `claims(sub)` is what idp said last: name, user name, address, and whether it is confirmed. The address is no way to find an account, here neither.
- `state()` is for a page for administrators: connected or not, heard when, and what is wrong.
- There is no switch that accepts a sign-in without its announcement. Keep the [local sign-in](#the-rules) for the day on which idp is down.

| In the log | What to do |
|---|---|
| `sessions are compared with idp, as of …` | nothing: after a start, and once a day |
| `comparing sessions with idp: …` | nothing, if it is rare. `the event after … is missing` again and again: somebody else reads the events of this program. Give it a new secret or connect it anew |
| `comparing sessions with idp: event … cannot be read: …` | idp has it in its log, too. Somebody between the two, or a mistake |
| `no news about sessions: …` | the program goes on by the table above. The kit asks again, after half a minute at most |
| `no news about sessions: … says 404` | this idp does not tell of sessions yet |
| `no news about sessions: the program cannot say …` | [what the program tells idp](#what-the-program-tells-idp) fails. Until it works, nothing is heard and nobody signs in |
| `the program has not cleared up after …, who is gone: …` | what the program does with [whoever is gone for good](#gone-for-good) fails. The kit tells it again, the first time after a second, later every ten minutes |
| `… it is an older copy` | idp was restored without its new epoch, or it is another idp |
| `what was kept about sessions is no use: …` | nothing: everybody signs in again |

What the page says when `confirm` refuses: *The identity service has not confirmed this sign-in. Try again.* The reason belongs into the log, as a warning: it is a broken
connection or an attack.

## Accounts that idp keeps

Needs idp (from the version that takes accounts from services) and [the watch](#confirmed-a-second-leg-and-out-means-out). Each account has **one keeper**: the
program itself, or idp. The program knows it by a column beside the account, `kept_by`, and never looks for a password of its own if it is idp. What idp allows a program is set
there; everything here is off at first, and then `NotAllowed`. A program that connects itself says in `About.accounts` / `Accounts` what it can do (`link`, `keep`, `change_here`).

### Typing address and password here

For accounts that idp keeps, on the page that the program has anyway: `sign_in_here` / `SignInHere`.

1. Look up the account by the address. Is it kept here? Then as always, and idp hears nothing. Is it kept by idp, or not known? Then ask idp.
2. Put what was typed into `Password` at once, and give it `from`, the address of the browser, found [as for the guard](#where-somebody-is-and-how-they-signed-in): idp
   counts wrong passwords by it. With a wrong one, such as that of your proxy, a few wrong passwords lock out everybody.
3. The answer is one of two:
   - **a person**: `confirm(trip, person)`, and then as in the callback. Without `confirm` nobody is signed in;
   - **an address for the browser** and a trip: keep the trip as after `begin`, say *Continue at id.example.org*, and go on in the callback. Everybody with a passkey, an app
     or administrative rights gets this, and everybody after too many wrong ones. It does not say that the password was right.
4. A refusal: the [table above](#what-can-come-back). `Wrong` sounds the same as for an account that is kept here.

`Password` cannot be printed, logged or serialized, and is good for one call: then it is wiped. What the web framework and the HTTP client hold of it is out of reach, so let go of
the request soon, and never log one. The kit sends it once. Whoever wants to try again types again.

### Changing the password

`change_password` / `ChangePassword`, with the `person.session` of the session in which it is done, the current and the new password, and the address of the browser.

- **Done:** every other session of the account ends, here as well; the watch hears of it. This one goes on.
- **An address:** this account does it at idp. Nothing is changed; lead them there, in a second window.
- After `Unavailable` nobody knows whether it is changed. Say so, and do not repeat it by yourself.

### Moving an account to idp

The person is signed in here, and has typed their password **here** once more. Then `begin` with `Move` / `ToMove`: address, name, the hash of the password (argon2id or scrypt in the usual
text form) and whether the account administers something here, or whatever of it there is. It goes from the program to idp and never through the browser.

In the callback, in this order:

1. The browser is still signed in, with the session that began it.
2. `finish`. It refuses if the ID token does not say that this was a move.
3. `confirm`.
4. **Is `person.purpose` `Move`?** Only then the account is handed over. `Cancelled` is the person's no: nothing has changed.
5. No other account here is connected with this `subject`. Else say so, and change nothing.
6. **One transaction:** `kept_by` is idp, `issuer` and `subject` are written, the **old hash is deleted**, all other sessions of the account are ended.
7. `person.session` goes into the session that is left. Then `changed()` / `Changed()`, [see below](#what-the-program-tells-idp).

Not before 6 and not in two steps: an account with two keepers has two passwords, and one without any lets nobody in. Its id stays, and with it everything that belongs to it.

### Separating it again

The person wants their account back here, with a password of its own. Begin with `Separate` / `ToSeparate` and the `subject` of the account, never one out of the browser. idp has them sign in anew.

1. In the callback `finish` and `confirm`, and `person.purpose` is `Separate`. Whoever is not `subject` is refused (`SomebodyElse`).
2. They choose a password for this program. Keep in the session, for a few minutes, that they may.
3. **One transaction:** the new hash is written, `kept_by` is the program, `issuer` and `subject` are removed, all other sessions are ended. Until then idp keeps the account.
   The session that is left does not hang on idp any more: it has no `sid`, and nobody asks the watch for it.
4. `forget` the sessions of idp that belonged to it, the one of this trip too, and then `changed()`. The comparison does not name the account any more, and idp and the watch forget it.

Refuse it for an account that the watch does not call `Goes`, and in a program that is set to accounts at idp only.

### What the program tells idp

With each comparison, after a start and once a day, the watch asks the program (`watch::Program` / `watch.Program`). Each is optional:

| | |
|---|---|
| `accounts` | **every** `subject` that is connected here, whoever is closed as well. Whom it leaves out, idp forgets for this program. A part of them is worse than nothing: then leave the function out. Whoever is signed in is added by the watch |
| `administrators` | those of them who administer something here: they need a second factor at idp and cannot type their password here. Leave it out if the program takes its rights from idp. Nobody at all is an empty list |
| `kept_here` | how many accounts the program still keeps itself, a number for idp's administrators |

After any of this has changed, and after its transaction: `changed()` / `Changed()`. The watch compares within a second or two, once for all that has changed until then. If a function
fails, nothing is compared and nothing is heard until it works again, as with the store: a list that is missing by mistake would cost people their connection.

## Gone for good

Whoever deletes their account at idp has 30 days to change their mind. During that time it is `Closed`. After it idp has nothing of them left, and tells every program where they have been.
Then the program should not have their name and address either.

```mermaid
sequenceDiagram
    participant I as idp
    participant K as the kit
    participant P as Program
    I->>K: gone for good
    K->>K: into the store
    loop until it works
        K->>P: gone(sub)
        P->>P: one transaction: empty the account, separate it
    end
    K->>I: the accounts that are left, with the next comparison
    Note over I: it is not among them: cleared up
```

Give `watch::Program::gone` / `watch.Program.Gone`. It gets the `subject` and does its part:

1. Find the account that is connected with it. **Nobody found is no failure:** there is nothing left to do.
2. **One transaction:** name, address, sessions, keys, and whatever else is about the person are deleted or emptied, **and the account is separated** from idp, so that `accounts` does not name it any
   more. Rows of others that point to the account need not go with it: keep the account's row and its id, and empty the rest.
3. Return. An error means that it is not done, and the kit tells it again, also after a restart.

- **There is no way back**, so nothing else says it: not `Closed`, not a program that idp does not know any more, not an account that idp has never heard of.
- Several processes of a program may be told at the same moment, and one of them more than once.
- An account that was only connected, and is kept by the program: it belongs to the program and has its own password. Then separating it is all there is to do.
- Give `accounts` as well. By that idp hears who is cleared up after, and shows its administrators where somebody still is. Without it idp cannot tell, and an administrator has to look in the program.
- **An old backup of the program** brings back whoever was deleted since. idp 1.4 and newer says once more that they are gone, and `gone` is called once more. With an older one they
  are not known, and stay.
- Copies that the kit does not know of stay the program's own affair: logs, files, backups. The kit itself forgets name and address with the first word of idp.
- A program that leaves it out goes on as before: the account is closed for good, and what it has of the person stays. Whoever was gone before the program could clear up is told when it can.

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
- A key of the program's own has its own list of actions and no `chosen`. Whoever makes a key with a chosen role can give it no more than that role has: ask `check` with it, as for everything.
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
   No new session, no other account. With the watch: [`confirm`](#confirmed-a-second-leg-and-out-means-out) first, and the name of the session at idp is a new one.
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

## Keys of agents and scripts

Needs idp (from the version that gives bundles in format 2) and [the guard](#what-somebody-may-do) in the mode `idp` or `compare`. People make a key at idp, for an agent such as Claude or for
a script, or they connect an app there; the program has no page for it and keeps nothing. A key acts for its owner: it may do what it was made for **and** what they may do themselves,
whichever is less, and never what only a person can do.

```mermaid
flowchart LR
    R[request] --> M{guard.machine<br/>with the header}
    M -- "none: no key of idp" --> S[session, or a key<br/>of the program's own]
    M -- "not good" --> N["401 with challenge,<br/>or 503"]
    M -- "a machine" --> A[account of its owner,<br/>by sub]
    A --> C{guard.check<br/>with the machine}
    C --> Y[done by<br/>“Ada #40;agent: claude#41;”]
    C -- no --> F["403: the words of the refusal"]
```

For a program that has an API:

1. **First of all**, before any session is looked for: `guard.machine(header)` / `g.Machine(ctx, header)` with the value of `Authorization`, and never with something out of the address: that ends in logs.
   - *none*: there is no key of idp in it. Go on as always, with the session and its protection against requests from other sites, or with a key of the program's own.
   - *refused*: answer `refused.status()`. With 401 goes the header `WWW-Authenticate`: `challenge(refused, …)`. 503 means that idp has to be asked and does not answer; the key may be
     good. **Do not try the session then.** The reason goes to the log and holds nothing of the key.
   - *a machine*: go on here.
2. Look up the account by `machine.sub`. Nobody here is connected with it: 403.
3. **No cookie, and no check for requests from other sites:** no browser sends this header by itself. Nothing for a session either: no chosen role, no "see it as somebody else", nothing that is switched off
   for a while.
4. `check` with the machine in the account. `now` needs only the address it comes from; how somebody signed in counts for nothing here.
5. A no is a 403 with the words of `for_person`, also for an agent: it reads *This key was not made for “Write pages” (page.edit).* and can ask its owner for `page.edit` at idp. The web app finds the
   name as `name` beside the code `key`. What needs a proof is `in_person`: nobody can sign in again for a key.
6. **Who did it:** `machine.by("Ada")` is *Ada (agent: claude)* or *Ada (script: backup)*, with the name of the owner as the program knows it. Keep `machine.id` and `machine.sub` beside it, for names
   change. The guard's own line has `by=agent:<id>`.
7. What stays open, such as a stream, asks `machine` again from time to time, once a minute for instance: a key that is ended counts no more within a second or two.

- A key works the moment it is made. If the guard does not know it, it asks idp at once, for 5 s at most and once a second for all together, however many try.
- idp may be away: keys go on like the rights, for 24 hours, and what manages for 15 minutes.
- With `own`, no key of idp is good. With `compare` the program's own roles decide what the owner may do, and the key limits it.
- idp hears which keys are used, up to half a minute later, and shows it to their owners.
- An idp from before knows no keys. Then every one is refused, and nothing else changes.

### A program with MCP

An app that brings no key finds idp by itself, and its owner connects it there. The program says where:

1. `Resource::new("https://notes.example.org/mcp", provider.issuer())` / `guard.NewResource`. **The host has to be the one of the address for the way back from signing in**: by it idp knows the program.
   Two programs at one host cannot be connected.
2. Answer `resource.path()` with `resource.json()`, `application/json`, to everybody.
3. Without a key, or with one that is not good: 401 with `challenge(refused, resource)`. An app begins, or renews what it has, because of this header, so it must not be missing.
4. A 403 gets `decision.challenge(resource)` / `Challenge` as its `WWW-Authenticate`, if there is one: the app can ask the owner for more. None: more would not help.

The program does not see whether somebody made a key by hand or connected an app, and need not know.

## Another program that comes for itself

Needs idp (from the version that gives bundles in format 3) and [the guard](#what-somebody-may-do) in the mode `idp` or `compare` on the side that is called; on the side that calls,
a [connection by one line](#connecting-with-idp-by-one-line). A program that has something to do in another one, with nobody in front of it, gets roles there at idp, like a person. It proves who it is
with the key that it has anyway: nobody makes a password or a key for it, and nobody has to renew one.

```mermaid
sequenceDiagram
    participant D as Digest
    participant N as Field Notes
    participant I as idp
    I-->>N: who may come, with which key and which roles (in the bundle)
    D->>D: proof_for("field-notes"), signed with its own key
    D->>N: GET /api/pages, Authorization: Bearer …
    N->>N: guard.caller: signed by Digest, for me, now, not used yet?
    N->>N: guard.check_program: may Digest do this?
    N-->>D: 200, or 401, 403, 503
    N-->>I: Digest was here (with the next question)
```

### The one that calls

`idp.proof_for("field-notes")` / `idp.ProofFor` returns the value of `Authorization`, whole.

- **A new one for each call**, also for one that is sent a second time: it is good once, for a minute, for this one program.
- Send it over https only, and do not follow a redirect to another host with it.
- The id of the other program belongs into the settings. Never take it out of an answer: whoever may say it gets a proof that is good elsewhere.
- idp is not asked for it and may be away. An error means that this program is not connected, or has found out that it is a copy.
- 401: the other one does not know this program, or not with this key: it has no role there (any more). 403: it lacks a role for this. Both are for people to mend, at idp. 503: try again later.

### The one that is called

1. `guard.takes_programs()` / `g.TakesPrograms()` after the start. Only then does idp offer this program for the roles of others.
2. **First of all**, before any session is looked for: `guard.caller(header)` / `g.Caller(ctx, header)`, in place of `machine`. It is one of four:
   - *nobody*: go on as always, with the session or with a key of the program's own;
   - *a machine*: go on as with [keys](#keys-of-agents-and-scripts);
   - *a program*: go on here;
   - *refused*: answer `refused.status()`, and do not try the session. The reason goes to the log.
3. `check_program(program, action, thing, now)` / `CheckProgram` in place of `check`. `now` needs only the address it comes from. A no is a 403 with the words of `for_person`.
4. **The program itself says which data another one reaches.** A person has an account, with a team, a customer or notes of their own; another program has none, and idp knows nothing of the data.
   So `check_program` says that Digest may read pages, and not whose. In a program with several customers, an administrator has to say on a page which of them Digest reaches (`guard.programs()` /
   `g.Programs()` names those that have a role), and until somebody has said it, it reaches **none**. A query that filters by the account of who asks must not become one without a filter.
5. No cookie, no session, and no account that is made up for it.
6. **Who did it:** `program.by()` is *Digest (program)*. Keep `program.id` beside it. The guard's own line begins with `program=<id>` instead of `person=`.

- It has what it was given by name, and not what everyone has. Rules that count for everybody or for keys count for it too, networks included.
- What only a person can do, and what needs a proof, it never can: `in_person`.
- A new role, and a program that was connected anew, count at once: if the guard does not know it, it asks idp, as for a key.
- idp may be away: programs go on like the rights, for 24 hours, and what manages for 15 minutes.
- With `compare`, idp decides about programs all the same: the program has no roles of its own for them. With `own` none gets in.
- With several processes that share the work, each remembers only the proofs that it has seen itself. Who reads one on its way could use it a second time at another one, within its minute: so https, also inside.
- The clocks of the two may differ by a minute. More than that is refused, and the reason says so.

## What it tells people, set at idp

Needs idp from the version with channels on. People can set at idp what each of their programs tells them, on one page.
The program keeps the settings, its rules and its own page; idp asks it when somebody looks, and keeps nothing of it.

```mermaid
sequenceDiagram
    participant P as Program
    participant I as idp
    participant B as Page at idp
    P->>I: opens a channel, and keeps it open
    B->>I: Ada looks at her settings
    I->>P: ways(Ada)
    P-->>B: comments once a day, storage at once …
    B->>I: comments: never
    I->>P: choose(Ada, "comments", listed, never)
    P-->>B: how they go now, or "this guards your notebook"
```

1. **Three functions**, `Notifications` in both languages: how they go (`ways`), change all at once (`choose_preset` / `ChoosePreset`), change one kind (`choose` / `Choose`). They lead to
   what the program's own page uses. Each returns how things are afterwards.
2. **Keep the channel**, beside the guard and the watch: `Channel::keep(&idp, Program::default().notifications(settings), log)` in Rust, with the feature `channel`, as long as the value lives;
   `channel.Keep(ctx, idp, channel.Program{Notifications: settings}, log)` in Go, until `ctx` ends.
   Without a [connection by one line](#connecting-with-idp-by-one-line) it is `Channel::start` / `channel.Start`, with idp's **internal** address, client id and secret as for signing in, and the
   certificate of idp's own CA (`idp backchannel ca`).
3. **Phones and browsers**, only if the program shows news there by itself, also when no page is open: `devices` says how many this person has signed up and which kinds they show,
   `choose_push` changes that for one kind. In Rust both are functions of `Notifications` that have an answer already, *none*; in Go they are the interface `channel.WithDevices`, which the same
   value has as well. Signing one up stays on the program's own page: a browser asks for each address by itself. idp learns the number, and shows the column only from the version after 1.4 on.

- **Whom it is about** is `account`, the `subject` of a person. Nobody here with it: `No::Account` / `channel.ErrNoAccount`.
- **The rules stay here.** Whoever sits at an open session at idp may be a thief: what guards an account cannot be switched off, there as little as here. `No::Allowed("…")` /
   `channel.NotAllowed("…")` says why, in the words of the program. What always comes stands in `always`, in words, and not among the kinds.
- **Words** are plain text of one line: a name up to 60 characters, a sentence up to 200. `language` says what the person reads; a program that does not speak it takes its own.
- **Three seconds** for an answer, and several questions may come at once.
- **It needs no open door.** The program calls idp, over HTTP/2 at its internal address. A proxy in between must let HTTP/2 through.
- The channel ends every ten minutes, with its token, and the next one is there before anybody notices. Without one, idp says that the program is not reached. Everything else goes on.
- An older idp says that it has no channels. That stands in the log once, and it is asked again every ten minutes.

`person.language` after signing in, and `language` among the claims of the watch, are what somebody has chosen at idp. Ask for the scope `profile`.

## Tests

Both packages bring a provider for tests, a real server that misbehaves on request: `oidctest` in Go, the feature `testing` in Rust.
Whoever comes is signed in at once, as `sub-1`, `ada@example.org`, as strongly as was asked for, unless the switches say otherwise. It takes every manifest and gives the roles that the test
gives (`give("sub-1", ["editor"])`); on request it sends old rights, strange ones, another program's, or none. `line()` gives a line with a new pairing key;
`forget`, `move_program` and the switches `register_says` and `answer_lost` are for what comes later. With the switch `may_ask` a program without a pairing key waits
until `approve` or `decline`.

It also announces who signs in, and tells of `end_session(person.session)`, `close_account("sub-1")`, `open_account`, `remove_account` and `rename`; `watch(log)` gives the
settings. The switches under `events` announce late, never, or somebody else, revoke before the callback, and sign events wrongly; `set_epoch`, `close_stream` and
`end_tokens` are for what idp does over time.

Somebody whom the watch has never heard of counts as closed, also for a key: a test in which nobody signs in first calls `OpenAccount` / `open_account`.

It takes the password `PASSWORD` / `oidctest.Password` for `ada@example.org`, until `set_password` or the program changes it, and says yes to every move and every separation. `said("/oauth/challenge")`,
`said("/authorize")` and so on are what the program sent last, `compared()` what it told of itself. The switches: `redirect_to_web` sends people on to the browser, `code_for_another` gives the
code of somebody else, `challenge_says`, `password_says` and `push_says` say anything instead (`slow_down`, `weak_password`, `unauthorized_client`, a word that nobody knows), `claims`
with `idp_purpose` leaves the purpose out or sends a wrong one, and `answer` with `access_denied` is the person's no.

It makes keys for agents and scripts: `make_key` returns the text of one, `connect` what an app gets, `new_secret` gives another text and keeps the one before for a while, `end_key` ends it at once.
`used()` are those that the program has told of. The switch `format_1` is an idp that knows no keys yet.

Other programs come for themselves: `give_program("digest", ["reader"])` / `GiveProgram`, and `proof("digest")` / `Proof` is what this one sends as `Authorization`, for one call. `connect_program_anew` gives it
another key, `take_program` takes its roles, and `programs_used()` are those that the program has told of.

**Time:** `later(…)` / `Later` lets hours pass for every guard and every watch that asks it. To test 20 minutes or 25 hours without idp: the switch `silent`, then `later`.
