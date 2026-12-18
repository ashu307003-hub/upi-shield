const assert = require("node:assert/strict");
const fs = require("node:fs");
const Module = require("node:module");
const path = require("node:path");
const { test } = require("node:test");
const ts = require("typescript");

const apiPath = path.resolve(__dirname, "../src/api.ts");

function loadApi(secureStore) {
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
      return { File: class LocalFile extends Blob {} };
    }
    if (request === "expo-secure-store") return secureStore;
    return originalLoad.call(this, request, parent, isMain);
  };

  try {
    apiModule._compile(compiled, apiPath);
  } finally {
    Module._load = originalLoad;
  }

  return apiModule.exports;
}

function secureStoreMock() {
  const deletedKeys = [];
  return {
    deletedKeys,
    getItemAsync: async () => null,
    setItemAsync: async () => undefined,
    deleteItemAsync: async (key) => deletedKeys.push(key),
  };
}

function jsonResponse(status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

test("logout deletes the stored token after successful server revocation", async () => {
  const store = secureStoreMock();
  const api = loadApi(store);
  const originalFetch = global.fetch;
  global.fetch = async () => new Response(null, { status: 204 });

  try {
    await api.logout("https://api.example", "session-token");
    assert.deepEqual(store.deletedKeys, ["upi-shield-session-token"]);
  } finally {
    global.fetch = originalFetch;
  }
});

test("logout clears a token the server confirms is already invalid", async () => {
  const store = secureStoreMock();
  const api = loadApi(store);
  const originalFetch = global.fetch;
  global.fetch = async () => jsonResponse(401, { detail: "Session expired" });

  try {
    await api.logout("https://api.example", "expired-token");
    assert.deepEqual(store.deletedKeys, ["upi-shield-session-token"]);
  } finally {
    global.fetch = originalFetch;
  }
});

test("logout preserves the token when the server returns an error", async () => {
  const store = secureStoreMock();
  const api = loadApi(store);
  const originalFetch = global.fetch;
  global.fetch = async () => jsonResponse(503, { detail: "Unavailable" });

  try {
    await assert.rejects(
      api.logout("https://api.example", "session-token"),
      (error) => error instanceof api.ApiError && error.status === 503,
    );
    assert.deepEqual(store.deletedKeys, []);
  } finally {
    global.fetch = originalFetch;
  }
});

test("logout preserves the token when the request cannot reach the server", async () => {
  const store = secureStoreMock();
  const api = loadApi(store);
  const originalFetch = global.fetch;
  global.fetch = async () => {
    throw new TypeError("Network unavailable");
  };

  try {
    await assert.rejects(api.logout("https://api.example", "session-token"));
    assert.deepEqual(store.deletedKeys, []);
  } finally {
    global.fetch = originalFetch;
  }
});
