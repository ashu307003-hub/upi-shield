const assert = require("node:assert/strict");
const fs = require("node:fs");
const Module = require("node:module");
const path = require("node:path");
const { test } = require("node:test");
const ts = require("typescript");

const configPath = path.resolve(__dirname, "../src/config.ts");
const source = fs.readFileSync(configPath, "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;
const configModule = new Module(configPath, module);
configModule.filename = configPath;
configModule.paths = Module._nodeModulePaths(path.dirname(configPath));
configModule._compile(compiled, configPath);

const { resolveMobileEndpoints } = configModule.exports;

test("missing endpoints produce an explicit configuration error", () => {
  const config = resolveMobileEndpoints(undefined, "");

  assert.equal(config.apiUrl, "");
  assert.equal(config.webUrl, "");
  assert.match(config.configurationError, /EXPO_PUBLIC_API_URL is required/);
  assert.match(config.configurationError, /EXPO_PUBLIC_WEB_URL is required/);
});

test("valid endpoints are normalized to their origins", () => {
  const config = resolveMobileEndpoints(
    "https://api.example.test/",
    "https://web.example.test",
  );

  assert.equal(config.apiUrl, "https://api.example.test");
  assert.equal(config.webUrl, "https://web.example.test");
  assert.equal(config.configurationError, null);
});

test("endpoint paths and credentials are rejected", () => {
  const config = resolveMobileEndpoints(
    "https://user:pass@api.example.test/v1",
    "https://web.example.test",
  );

  assert.equal(config.apiUrl, "");
  assert.match(config.configurationError, /EXPO_PUBLIC_API_URL must be an HTTP\(S\) origin/);
});
