Verified fixes no longer propose a newer base image for a build stage
whose files are only copied into the final image (such a stage's OpenSSL
is not the one the application runs with). A build stage still moves
together with the runtime stage it builds for, so both stay on one
distribution release.
