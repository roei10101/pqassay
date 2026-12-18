// A Node.js HTTPS service on the standard library.
//
// The same code as node-https-good, with ecdhCurve left at its default. On
// Node 20 (see the Dockerfile) that default comes from the bundled OpenSSL
// 3.0, which has no post-quantum groups: the code is fine, the runtime is not.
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
