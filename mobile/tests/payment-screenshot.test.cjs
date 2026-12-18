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

test("payment screenshot uploads use bearer auth and leave multipart headers to fetch", async () => {
  const api = loadApi();
  const originalFetch = global.fetch;
  const originalFormData = global.FormData;
  let request;

  class MockFormData {
    values = [];

    append(name, value) {
      this.values.push([name, value]);
    }
  }

  global.FormData = MockFormData;
  global.fetch = async (url, init) => {
    request = { url, init };
    return new Response(
      JSON.stringify({
        assessment: "payment_text_detected",
        visible_status: "success_claimed",
        amount: "₹200",
        masked_upi_id: null,
        reference_last_four: null,
        signals: [],
        notice: "Confirm the transaction in your bank or UPI app.",
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };

  try {
    const result = await api.checkPaymentScreenshot(
      "https://api.example",
      "session-token",
      {
        uri: "content://photos/payment.png",
        fileName: "payment.png",
        mimeType: "image/png",
      },
    );

    const headers = new Headers(request.init.headers);
    assert.equal(request.url, "https://api.example/mobile/payment-screenshot/check");
    assert.equal(headers.get("Authorization"), "Bearer session-token");
    assert.equal(headers.has("Content-Type"), false);
    assert.equal(request.init.body.values[0][0], "screenshot");
    assert.equal(request.init.body.values[0][1].type, "image/png");
    assert.equal(result.visible_status, "success_claimed");
  } finally {
    global.fetch = originalFetch;
    global.FormData = originalFormData;
  }
});

test("unsupported mobile image formats are rejected before upload", async () => {
  const api = loadApi();
  await assert.rejects(
    api.checkPaymentScreenshot("https://api.example", "session-token", {
      uri: "content://photos/payment.heic",
      fileName: "payment.heic",
      mimeType: "image/heic",
    }),
    /Choose a PNG, JPEG, or WebP screenshot/,
  );
});
