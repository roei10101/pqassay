# A supported_groups list written before post-quantum groups existed (or
# copied from such a config). It replaces OTP's default list, so
# x25519mlkem768 is never negotiated, on OTP 29 too.
# Fix: delete it, or put :x25519mlkem768 first:
#   [supported_groups: [:x25519mlkem768, :x25519, :secp256r1, :secp384r1]]
[supported_groups: [:x25519, :secp256r1, :secp384r1]]
