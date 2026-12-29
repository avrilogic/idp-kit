# idp-kit for Go

```go
provider, err := idpkit.New(idpkit.Settings{
	Issuer:       "https://id.example",
	ClientID:     "my-service",
	ClientSecret: idpkit.Secret(fromAFile),
	Redirect:     "https://my-service.example/auth/idp/callback",
})

address, trip, err := provider.Begin(ctx, idpkit.SignIn) // or SignUp, Again
// keep trip on this side, send the browser to address

person, err := provider.Finish(ctx, trip, r.URL.RawQuery)
if r, ok := errors.AsType[*idpkit.Refusal](err); ok {
	// r.Kind for the page, r.Reason for the log
}
```

With idp one line is enough, and no secret is carried ([how](../docu/use.md#connecting-with-idp-by-one-line)):

```go
idp, err := idpkit.Open(ctx, os.Getenv("IDP"), idpkit.About{
	Redirect: "https://notes.example.org/auth/idp/callback",
	Software: "field_notes",
	Version:  "1.4.0",
}, store, nil) // store: Load and Swap of one text

if provider := idp.Provider(); provider != nil { // nil while it is not connected
	address, trip, err := provider.Begin(ctx, idpkit.SignIn)
}
state, err := idp.Connect(ctx, pasted) // on a page for administrators
```

What somebody may do, by roles given at idp or by the program's own:

```go
//go:embed manifest.json
var manifest []byte

g, err := guard.Start(ctx, manifest, settings, store) // store: Load and Save of one text

account := guard.Account{ID: "7", Sub: sub, Roles: []string{"editor"}}
answer := g.Check(account, "page.edit", nil, rights.Now{})
if refusal := answer.ForPerson(); refusal != nil {
	slog.Warn("refused", "why", answer.ForLog())
	http.Error(w, refusal.String(), http.StatusForbidden) // This needs “Write pages”. Ada can help.
}
```

`guard.With(ctx, idp, manifest, mode, log, store)` follows a connection by one line; `guard.WithoutIdp(manifest, log)` is the same without idp.

Agents and scripts come with keys of idp ([how](../docu/use.md#keys-of-agents-and-scripts)); ask for them first:

```go
machine, refused := g.Machine(ctx, r.Header.Get("Authorization")) // both nil: no key, look for the session
if refused != nil {
	// Status is 401, with guard.Challenge(refused, nil) as WWW-Authenticate, or 503.
	http.Error(w, "", refused.Status())
	return
}
account := guard.Account{ID: "7", Machine: machine} // the account of machine.Sub
```

Other programs come for themselves, with roles of their own ([how](../docu/use.md#another-program-that-comes-for-itself)). Here one is called, there one calls:

```go
g.TakesPrograms()
caller, refused := g.Caller(ctx, r.Header.Get("Authorization")) // in place of Machine, with caller.Machine
if caller.Program != nil {
	answer := g.CheckProgram(caller.Program, "page.read", nil, rights.Now{}) // whose pages, the program says itself
}

proof, err := idp.ProofFor("field-notes") // a new one for each call
request.Header.Set("Authorization", string(proof))
```

Signed in means signed in at idp ([how](../docu/use.md#confirmed-a-second-leg-and-out-means-out)): `watch.With(ctx, idp, watch.Program{}, store, log)`, then `w.Confirm(ctx, trip, person)` in the callback and `w.Session(ctx, person.Session)` at each request.

For accounts that idp keeps ([how](../docu/use.md#accounts-that-idp-keeps)), the program's own page can take the password, `provider.SignInHere(ctx, idpkit.Typing{…})`, and change it, `provider.ChangePassword(ctx, idpkit.Change{…})`. `idpkit.ToMove(…)` and `idpkit.ToSeparate(subject)` are wishes for `Begin`.

What the program tells people can be set at idp ([how](../docu/use.md#what-it-tells-people-set-at-idp)): `channel.Keep(ctx, idp, channel.Program{Notifications: settings}, log)`.

Package `idpkit`; the only dependency is `go-jose`, and Connect for the package `channel`. Tests: `idpkit/oidctest`.
What the service has to do itself: `docu/use.md` in the repository.
