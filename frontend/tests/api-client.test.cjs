const assert = require("node:assert/strict");
const fs = require("node:fs");
const Module = require("node:module");
const path = require("node:path");
const { test } = require("node:test");
const ts = require("typescript");

const clientPath = path.resolve(__dirname, "../lib/api/client.ts");

function loadClient() {
  const source = fs.readFileSync(clientPath, "utf8");
  const compiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
    },
  }).outputText;
  const clientModule = new Module(clientPath, module);
  clientModule.filename = clientPath;
  clientModule.paths = Module._nodeModulePaths(path.dirname(clientPath));
  clientModule._compile(compiled, clientPath);
  return clientModule.exports;
}

test("read requests retry once after a transient network failure", async () => {
  const { apiRequest } = loadClient();
  const originalFetch = global.fetch;
  let attempts = 0;

  global.fetch = async () => {
    attempts += 1;
    if (attempts === 1) throw new TypeError("fetch failed");
    return new Response(JSON.stringify({ status: "ok" }), {
      headers: { "Content-Type": "application/json" },
    });
  };

  try {
    const result = await apiRequest("/health", {}, 100);
    assert.deepEqual(result, { status: "ok" });
    assert.equal(attempts, 2);
  } finally {
    global.fetch = originalFetch;
  }
});

test("read requests retry once after a transient gateway response", async () => {
  const { apiRequest } = loadClient();
  const originalFetch = global.fetch;
  let attempts = 0;

  global.fetch = async () => {
    attempts += 1;
    return attempts === 1
      ? new Response("starting", { status: 503 })
      : new Response(JSON.stringify({ status: "ok" }), {
          headers: { "Content-Type": "application/json" },
        });
  };

  try {
    const result = await apiRequest("/health", {}, 100);
    assert.deepEqual(result, { status: "ok" });
    assert.equal(attempts, 2);
  } finally {
    global.fetch = originalFetch;
  }
});

test("write requests are not retried and explain uncertain completion", async () => {
  const { ApiError, apiRequest } = loadClient();
  const originalFetch = global.fetch;
  let attempts = 0;

  global.fetch = async () => {
    attempts += 1;
    throw new TypeError("fetch failed");
  };

  try {
    await assert.rejects(
      apiRequest("/captures", { method: "POST" }, 100),
      (error) =>
        error instanceof ApiError &&
        error.status === 0 &&
        /check whether the action completed/i.test(error.message)
    );
    assert.equal(attempts, 1);
  } finally {
    global.fetch = originalFetch;
  }
});

test("read requests stop after the configured timeout and retry budget", async () => {
  const { ApiError, apiRequest } = loadClient();
  const originalFetch = global.fetch;
  let attempts = 0;

  global.fetch = async (_url, init) => {
    attempts += 1;
    return new Promise((_resolve, reject) => {
      const abort = () => reject(new DOMException("Aborted", "AbortError"));
      if (init.signal.aborted) {
        abort();
      } else {
        init.signal.addEventListener("abort", abort, { once: true });
      }
    });
  };

  try {
    await assert.rejects(
      apiRequest("/health", {}, 5),
      (error) =>
        error instanceof ApiError &&
        error.status === 408 &&
        /starting after inactivity/i.test(error.message)
    );
    assert.equal(attempts, 2);
  } finally {
    global.fetch = originalFetch;
  }
});
