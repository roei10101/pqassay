Middlebox personas for the client role: `client.no-classical-retry` now
also checks what the application does when a middlebox resets (TCP RST) or
closes the connection on a ClientHello that carries the hybrid key share.
An application that then connects again without `X25519MLKEM768` can be
downgraded by anyone who can inject a reset. Example:
`client-broken-middlebox-retry`.
