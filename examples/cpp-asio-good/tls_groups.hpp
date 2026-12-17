#pragma once
#include <openssl/ssl.h>

// No groups call: OpenSSL 3.5's defaults apply, which offer and prefer
// X25519MLKEM768 and keep X25519 and the NIST curves for older clients.
inline void configure_groups(SSL_CTX *) {}
