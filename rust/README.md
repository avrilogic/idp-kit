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

`Guard::own(manifest, log)` is the same without idp. The store is two functions over one row:

```rust,ignore
impl Store for Rights {
    async fn load(&self) -> Result<Option<String>, StoreError> { … }
    async fn save(&self, text: &str) -> Result<(), StoreError> { … }
}
```

`reqwest` and `jsonwebtoken` on `aws-lc-rs`, no OpenSSL. Feature `testing`: a provider for tests.
What the service has to do itself: `docu/use.md` in the repository.
