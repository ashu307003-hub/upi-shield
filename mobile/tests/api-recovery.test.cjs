const assert = require("node:assert/strict");
const fs = require("node:fs");
const Module = require("node:module");
const path = require("node:path");
const { test } = require("node:test");
const ts = require("typescript");

const apiPath = path.resolve(__dirname, "../src/api.ts");

function loadApi() {
  const source = fs.readFileSync(apiPath, "utf8");
  const compiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      esModuleInterop: true,
    },
  }).outputText;
  const apiModule = new Module(apiPath, module);
  apiModule.filename = apiPath;
  apiModule.paths = Module._nodeModulePaths(path.dirname(apiPath));

  const originalLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "expo-file-system") {
      return { File: class LocalFile {} };
    }
    if (request === "expo-secure-store") {
      return {
        getItemAsync: async () => null,
        setItemAsync: async () => undefined,
        deleteItemAsync: async () => undefined,
      };
    }
    return originalLoad.call(this, request, parent, isMain);
  };

  try {
    apiModule._compile(compiled, apiPath);
  } finally {
    Module._load = originalLoad;
  }

  return apiModule.exports;
}

test("mobile read requests retry once after a transient network failure", async () => {
  const api = loadApi();
  const originalFetch = global.fetch;
  let attempts = 0;

  global.fetch = async () => {
    attempts += 1;
    if (attempts === 1) throw new TypeError("Network request failed");
    return new Response(JSON.stringify({ status: "ok" }), {
      headers: { "Content-Type": "application/json" },
    });
  };

  try {
    const result = await api.getDashboard("https://api.example", "token");
    assert.deepEqual(result, { status: "ok" });
    assert.equal(attempts, 2);
  } finally {
    global.fetch = originalFetch;
  }
});

test("mobile read requests retry once after a transient gateway response", async () => {
  const api = loadApi();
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
    const result = await api.getDashboard("https://api.example", "token");
    assert.deepEqual(result, { status: "ok" });
    assert.equal(attempts, 2);
  } finally {
    global.fetch = originalFetch;
  }
});

test("mobile write requests are not retried after a network failure", async () => {
  const api = loadApi();
  const originalFetch = global.fetch;
  let attempts = 0;

  global.fetch = async () => {
    attempts += 1;
    throw new TypeError("Network request failed");
  };

  try {
    await assert.rejects(
      api.login("https://api.example", "analyst@example.test", "password"),
      (error) =>
        error instanceof api.ApiError &&
        error.status === 0 &&
        /check whether the action completed/i.test(error.message),
    );
    assert.equal(attempts, 1);
  } finally {
    global.fetch = originalFetch;
  }
});

test("session restore distinguishes expired sessions from connection errors", () => {
  const api = loadApi();

  assert.equal(
    api.sessionRestoreErrorMessage(new api.ApiError("Unauthorized", 401)),
    "Your saved sign-in has expired. Sign in again.",
  );
  assert.equal(
    api.sessionRestoreErrorMessage(new api.ApiError("Offline", 0)),
    "Could not reconnect. Check your connection and sign in again.",
  );
});

test("mobile read requests abort after exhausting their timeout retries", async (t) => {
  const api = loadApi();
  const originalFetch = global.fetch;
  let attempts = 0;
  t.mock.timers.enable({ apis: ["setTimeout"] });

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
    const request = api.getDashboard("https://api.example", "token");
    const requestAssertion = assert.rejects(
      request,
      (error) =>
        error instanceof api.ApiError &&
        error.status === 408 &&
        /starting after inactivity/i.test(error.message),
    );
    t.mock.timers.tick(45_000);
    await new Promise(setImmediate);
    t.mock.timers.tick(500);
    await new Promise(setImmediate);
    t.mock.timers.tick(45_000);
    await new Promise(setImmediate);
    await requestAssertion;
    assert.equal(attempts, 2);
  } finally {
    global.fetch = originalFetch;
    t.mock.timers.reset();
  }
});
