// A Node.js https server, run unchanged on Bun. The ecdhCurve line is a
// common hardening setting from before post-quantum groups; it replaces
// the default groups, so X25519MLKEM768 is never negotiated.
// Fix: delete ecdhCurve, or put X25519MLKEM768 first.
import fs from "node:fs";
import https from "node:https";

https
  .createServer(
    {
      cert: fs.readFileSync("/app/cert.pem"),
      key: fs.readFileSync("/app/key.pem"),
      ecdhCurve: "X25519:prime256v1:secp384r1",
    },
    (req, res) => res.end(`hello from Bun ${process.versions.bun}\n`),
  )
  .listen(8443, "0.0.0.0");
