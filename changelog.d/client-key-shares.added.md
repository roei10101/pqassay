Client role: `client.key-shares` compares the keys in the application's
key shares across its runs and connections. The same key in separate runs
(fixed keys or a broken random source) fails; the same key in two
connections of one run warns (fails with `strict: true`). Reported only
when a key repeats. Example: `go-client-broken-seeded-rand`.
