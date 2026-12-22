Client role: `client.psk-modes` warns (fails with `strict: true`) when the
application offers TLS 1.3 session resumption without a key exchange
(`psk_ke`), which lets a server resume with neither `X25519MLKEM768` nor
forward secrecy. Reported only when `psk_ke` is offered. Example:
`client-weak-psk-ke`.
