Verified fix for Redis 7 Debian images (OpenSSL 3.0): the `FROM` line
moves to Redis 8 of the same variant (Debian trixie, OpenSSL 3.5), pinned
to its digest. Alpine tags are left alone, as their OpenSSL follows the
Alpine release.
