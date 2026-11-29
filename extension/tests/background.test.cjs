const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const extensionPath = path.resolve(__dirname, "..");

function createBackgroundHarness(initialCookie) {
  let messageListener;
  let cookie = initialCookie;
  const fetchCalls = [];
  let cookieReads = 0;
  const context = {
    AbortController,
    Date,
    JSON,
    URL,
    clearTimeout,
    setTimeout,
    fetch: async (url, options) => {
      fetchCalls.push({ url, options });
      return {
        ok: true,
        json: async () => ({ status: "unknown" }),
      };
    },
    chrome: {
      cookies: {
        get: async () => {
          cookieReads += 1;
          return cookie;
        },
      },
      runtime: {
        onMessage: {
          addListener: (listener) => {
            messageListener = listener;
          },
        },
      },
      storage: {
        local: {
          get: async () => ({ apiOrigin: "https://api.example" }),
        },
      },
    },
  };
  vm.createContext(context);
  context.importScripts = (script) => {
    const source = fs.readFileSync(path.join(extensionPath, script), "utf8");
    vm.runInContext(source, context);
  };

  const background = fs.readFileSync(
    path.join(extensionPath, "background.js"),
    "utf8",
  );
  vm.runInContext(background, context);

  return {
    fetchCalls,
    get cookieReads() {
      return cookieReads;
    },
    setCookie(value) {
      cookie = value;
    },
    check(url) {
      return new Promise((resolve) => {
        messageListener(
          { type: "upi-shield-check-url", url },
          {},
          resolve,
        );
      });
    },
  };
}

test("each URL check fetches a fresh verdict", async () => {
  const harness = createBackgroundHarness({ value: "session-token" });

  await harness.check("https://merchant.example/");
  await harness.check("https://merchant.example/");

  assert.equal(harness.fetchCalls.length, 2);
  assert.equal(harness.cookieReads, 2);
});

test("a missing session cannot reuse a verdict from an earlier session", async () => {
  const harness = createBackgroundHarness({ value: "first-session-token" });

  await harness.check("https://merchant.example/");
  harness.setCookie(null);
  const result = await harness.check("https://merchant.example/");

  assert.equal(result.status, "unauthenticated");
  assert.equal(harness.fetchCalls.length, 1);
  assert.equal(harness.cookieReads, 2);
});
