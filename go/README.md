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

`guard.WithoutIdp(manifest, log)` is the same without idp.

Package `idpkit`; the only dependency is `go-jose`. Tests: `idpkit/oidctest`.
What the service has to do itself: `docu/use.md` in the repository.
