module pqassay.example/go-client

go 1.27.5

// BROKEN: keeps tls.Config.Rand working after Go 1.26 started to ignore
// custom random sources in crypto (see rand.go).
godebug cryptocustomrand=1
