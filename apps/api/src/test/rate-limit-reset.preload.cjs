'use strict';
// Loaded into the built server only by a test harness that asks for it (engine-process.ts, `resettableRateLimits`), never by the
// server itself. The server's rate limiter keeps its windows in memory, so a test that must get past a limit (the conformance kit
// enrolling dozens of agents against a limit of ten a minute) otherwise waits out each minute. This opens one loopback port; a
// request to it empties the limiter's counters. The limits are the server's own and unchanged: it still answers 429 when a window
// is full, and a test that wants to see the 429 does not ask for the reset.
const http = require('node:http');
const path = require('node:path');
const { createRequire } = require('node:module');

const port = Number(process.env.STACK_TEST_RATE_LIMIT_RESET_PORT);
if (Number.isInteger(port) && port > 0) {
  const apiRequire = createRequire(path.join(__dirname, '..', '..', 'package.json'));
  const LocalStore = require(path.join(path.dirname(apiRequire.resolve('@fastify/rate-limit')), 'store', 'LocalStore.js'));
  const stores = new Set();
  const incr = LocalStore.prototype.incr;
  LocalStore.prototype.incr = function (...args) {
    stores.add(this);
    return incr.apply(this, args);
  };
  http
    .createServer((request, response) => {
      for (const store of stores) store.lru.clear();
      response.end('cleared');
    })
    .listen(port, '127.0.0.1')
    .unref();
}
