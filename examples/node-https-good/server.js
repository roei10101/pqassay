// A Node.js HTTPS service on the standard library.
//
// Migrated the simple way: Node 24 bundles OpenSSL 3.5, whose default groups
// offer and prefer X25519MLKEM768 and keep X25519 and the NIST curves for
// older clients. So ecdhCurve is left at its default ("auto"). To list the
// groups explicitly, use OpenSSL's syntax, for example
// ecdhCurve: "X25519MLKEM768 / X25519:P-256".
"use strict";
const fs = require("node:fs");
const https = require("node:https");

const options = {
  key: fs.readFileSync("/app/key.pem"),
  cert: fs.readFileSync("/app/cert.pem"),
  minVersion: "TLSv1.2",
};

https
  .createServer(options, (req, res) => {
    res.writeHead(200);
    res.end("hello\n");
  })
  .listen(8443, () => console.error("listening on 8443"));
