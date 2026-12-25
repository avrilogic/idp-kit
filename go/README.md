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

Package `idpkit`; the only dependency is `go-jose`. Tests: `idpkit/oidctest`.
What the service has to do itself: `docu/use.md` in the repository.
