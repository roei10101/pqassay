// A Node.js client that calls a TLS service once, as a service calling an
// API would.
//
// Migrated the simple way: Node 24 bundles OpenSSL 3.5, whose default groups
// offer X25519MLKEM768 first (with a key share) and keep X25519 and the NIST
// curves for servers without post-quantum support. So ecdhCurve is left at
// its default ("auto").
"use strict";
const fs = require("node:fs");
const tls = require("node:tls");

const host = process.env.PQLITMUS_HOST;
const options = {
  host,
  port: Number(process.env.PQLITMUS_PORT),
  servername: host,
  ca: fs.readFileSync(process.env.PQLITMUS_CA_FILE),
  minVersion: "TLSv1.2",
};

const socket = tls.connect(options, () => {
  // The callback runs only after the handshake and certificate check succeeded.
  console.error(`connected: ${socket.getProtocol()}`);
  socket.end();
  process.exitCode = 0;
});
socket.setTimeout(10000, () => {
  console.error("timed out");
  process.exit(1);
});
socket.on("data", () => {});
socket.on("error", (err) => {
  console.error(`TLS connection failed: ${err.message}`);
  process.exit(1);
});
