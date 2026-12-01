#!/usr/bin/env node
// Wait until a URL answers 2xx (used by `pnpm demo` before starting the fake engine). Max 90 s.
// Uses node:http without keep-alive and exits naturally: calling process.exit() while undici's
// pooled socket is closing trips a libuv assertion on Windows (Node 24).
import http from "node:http";

const url = process.argv[2];
if (!url) {
  console.error("usage: wait-for.mjs <url>");
  process.exitCode = 2;
} else {
  const deadline = Date.now() + 90_000;
  const probe = () =>
    new Promise((resolve) => {
      const req = http.get(url, { agent: false, timeout: 2000 }, (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode >= 200 && res.statusCode < 300));
      });
      req.on("timeout", () => req.destroy());
      req.on("error", () => resolve(false));
    });
  let ok = false;
  while (!ok && Date.now() < deadline) {
    ok = await probe();
    if (!ok) await new Promise((r) => setTimeout(r, 500));
  }
  if (!ok) {
    console.error(`Timed out waiting for ${url}`);
    process.exitCode = 1;
  }
}
