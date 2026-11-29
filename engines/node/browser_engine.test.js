import test from "node:test";
import assert from "node:assert/strict";
import {detectLoginSignals, resolveTargetUrls} from "./browser_engine.js";

test("detects password field", () => {
  assert.equal(detectLoginSignals("<input type=\"password\">", "https://example.test"), true);
});

test("does not invent login page", () => {
  assert.equal(detectLoginSignals("<main>Hello</main>", "https://example.test"), false);
});

test("prefers effective_url and non-standard port", () => {
  const res1 = resolveTargetUrls({target: "localhost", effective_url: "http://localhost:3000/app", port: 3000});
  assert.equal(res1.primary, "http://localhost:3000/app");
  assert.equal(res1.fallback, null);

  const res2 = resolveTargetUrls({target: "example.test", port: 8443});
  assert.equal(res2.primary, "https://example.test:8443");
  assert.equal(res2.fallback, "http://example.test:8443");
});

