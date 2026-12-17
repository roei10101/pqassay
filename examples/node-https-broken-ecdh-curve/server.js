// A Node.js HTTPS service on the standard library.
//
// Broken: the TLS options keep a pre-PQC hardening line (the curve list that
// Mozilla's "intermediate" configuration recommended before post-quantum
// groups). An explicit ecdhCurve replaces OpenSSL 3.5's defaults, so the
// service never offers X25519MLKEM768 even though Node 24 supports it.
// Fix: drop the line, or use ecdhCurve: "X25519MLKEM768 / X25519:P-256".
"use strict";
const fs = require("node:fs");
const https = require("node:https");

const options = {
  key: fs.readFileSync("/app/key.pem"),
  cert: fs.readFileSync("/app/cert.pem"),
  minVersion: "TLSv1.2",
  ecdhCurve: "X25519:prime256v1:secp384r1",
};

https
  .createServer(options, (req, res) => {
    res.writeHead(200);
    res.end("hello\n");
  })
  .listen(8443, () => console.error("listening on 8443"));
