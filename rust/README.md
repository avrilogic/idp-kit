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

`reqwest` and `jsonwebtoken` on `aws-lc-rs`, no OpenSSL. Feature `testing`: a provider for tests.
What the service has to do itself: `docu/use.md` in the repository.
