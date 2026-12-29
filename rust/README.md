# idp-kit for Rust

```rust,ignore
let provider = Provider::new(Settings {
    issuer: "https://id.example".into(),
    client_id: "my-service".into(),
    client_secret: from_a_file.into(),
    redirect: "https://my-service.example/auth/idp/callback".into(),
})?;

let (address, trip) = provider.begin(Wish::SignIn).await?; // or SignUp, Again
// keep `trip` on this side, send the browser to `address`

match provider.finish(&trip, query).await {
    Ok(person) => { /* person.issuer and person.subject are the person */ }
    Err(refusal) => { /* refusal.kind for the page, refusal.reason for the log */ }
}
```

With idp one line is enough, and no secret is carried ([how](../docu/use.md#connecting-with-idp-by-one-line)):

```rust,ignore
let about = About {
    redirect: "https://notes.example.org/auth/idp/callback".into(),
    software: "field_notes".into(),
    version: "1.4.0".into(),
    …
};
let idp = Idp::open(line.as_deref(), about, store, log).await?;

if let Some(provider) = idp.provider() { // none while it is not connected
    let (address, trip) = provider.begin(Wish::SignIn).await?;
}
let state = idp.connect(&pasted).await?; // on a page for administrators
```

What somebody may do, by roles given at idp or by the program's own:

```rust,ignore
let guard = Guard::start(include_str!("manifest.json"), settings, store).await?;

let account = Account { id: "7", sub: Some(&sub), roles: &["editor"], ..Account::default() };
let answer = guard.check(&account, "page.edit", &[], &Now::default());
if let Some(refusal) = answer.for_person() {
    tracing::warn!("refused: {}", answer.for_log());
    return forbidden(refusal); // This needs “Write pages”. Ada can help.
}
```

`Guard::with(&idp, manifest, mode, log, store)` follows a connection by one line; `Guard::own(manifest, log)` is the same without idp. The store is two functions over one row:

```rust,ignore
impl Store for Rights {
    async fn load(&self) -> Result<Option<String>, StoreError> { … }
    async fn save(&self, text: &str) -> Result<(), StoreError> { … }
}
```

Agents and scripts come with keys of idp ([how](../docu/use.md#keys-of-agents-and-scripts)); ask for them first:

```rust,ignore
match guard.machine(header).await { // the value of `Authorization`
    Ok(None) => { /* no key of idp: look for the session */ }
    Ok(Some(machine)) => {
        // the account of machine.sub
        let account = Account { id: "7", machine: Some(&machine), ..Account::default() };
    }
    Err(refused) => { /* refused.status(), and challenge(Some(&refused), None) as WWW-Authenticate */ }
}
```

Other programs come for themselves, with roles of their own ([how](../docu/use.md#another-program-that-comes-for-itself)). Here one is called, there one calls:

```rust,ignore
let guard = guard.takes_programs();
match guard.caller(header).await { // in place of `machine`
    Ok(Caller::Program(program)) => {
        // whose pages, the program says itself
        let answer = guard.check_program(&program, "page.read", &[], &Now::default());
    }
    …
}

let proof = idp.proof_for("field-notes")?; // a new one for each call
let request = request.header("Authorization", proof.reveal());
```

Signed in means signed in at idp ([how](../docu/use.md#confirmed-a-second-leg-and-out-means-out)): `Watch::with(&idp, (), store, log)`, then `watch.confirm(&trip, &person)` in the callback and `watch.session(&person.session)` at each request.

For accounts that idp keeps ([how](../docu/use.md#accounts-that-idp-keeps)), the program's own page can take the password, `provider.sign_in_here(Typing { … })`, and change it, `provider.change_password(Change { … })`. `Wish::Move(…)` and `Wish::Separate { subject }` are for `begin`.

`reqwest` and `jsonwebtoken` on `aws-lc-rs`, no OpenSSL. Feature `testing`: a provider for tests. Feature `channel`: [people set at idp what the program tells them](../docu/use.md#what-it-tells-people-set-at-idp); it brings `connectrpc` along.
What the service has to do itself: `docu/use.md` in the repository.
