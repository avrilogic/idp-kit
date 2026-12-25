# idp-rights

Says whether somebody may do something in a program: `check(who, action, thing, now)`. idp's own pages and the programs use this same crate, so *Why not?* at idp says
what the program does.

A program uses it through [`idp-kit`](../README.md), which fetches the rights and keeps them. The design, and why it is no language:
`docu/permissions.md` in `jean/idp`. The questions both this crate and the Go package answer: [cases/rights.json](../../cases/rights.json).
