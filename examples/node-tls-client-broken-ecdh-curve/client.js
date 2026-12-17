// A Node.js client that calls a TLS service once, as a service calling an
// API would.
//
// Broken: an explicit ecdhCurve from before the migration replaces OpenSSL
// 3.5's defaults, so the client never offers X25519MLKEM768 although Node 24
// supports it. Fix: drop the line, or put "X25519MLKEM768:" in front.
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
  ecdhCurve: "X25519:prime256v1:secp384r1",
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
