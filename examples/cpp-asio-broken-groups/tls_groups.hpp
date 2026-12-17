#pragma once
#include <openssl/ssl.h>

// A groups list from before post-quantum groups, as in many C++ TLS
// hardening snippets. It replaces OpenSSL's defaults, so X25519MLKEM768 is
// never negotiated although the library supports it.
// Fix: delete the call, or put the hybrid first in its own tuple:
//   SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768 / X25519:P-256:P-384");
inline void configure_groups(SSL_CTX *ctx) { SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384"); }
