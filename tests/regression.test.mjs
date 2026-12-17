/**
 * 审查回归用例：node --test tests/regression.test.mjs
 * @deepseek-ai/* 是宿主提供的 peer 依赖，这里用 vm 剥离 import/export 后
 * 注入 mock，只测试本插件自身的逻辑，无需安装宿主框架。
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import { homedir } from "node:os";
import { resolve } from "node:path";
import test from "node:test";
import vm from "node:vm";

const CODE = fs.readFileSync(new URL("../lib/index.js", import.meta.url), "utf8");

function load(env = {}) {
  let code = CODE.replace(/^import .*;$/gm, "")
    .replace(/^export \{.*\};$/gm, "")
    .replace('const crypto = await import("node:crypto");', "const crypto = __nodeCrypto;");
  const ctx = vm.createContext({
    __nodeCrypto: crypto,
    createHmac: crypto.createHmac, timingSafeEqual: crypto.timingSafeEqual,
    randomUUID: crypto.randomUUID, resolve, homedir,
    Buffer, console, setTimeout, clearTimeout, Promise, Math, Date, JSON,
    process: { env },
    z: { object: () => ({ parse: (c) => c }), string: () => ({ optional: () => ({}) }) },
    Service: class {}, SessionId: (s) => s,
    createUserMessage: () => ({}), defineTool: (t) => t,
  });
  vm.runInContext(code, ctx, { filename: "lib/index.js" });
  return ctx;
}

const logger = (logs) => ({
  info: (m) => logs.push(m), error: (m) => logs.push("ERROR " + m),
  warn: (m) => logs.push("WARN " + m), debug: () => {},
});

test("webhook 签名校验同时支持 sha256 与旧 sha1 头", () => {
  const ctx = load();
  const body = Buffer.from('{"action":"opened"}');
  const secret = "s3cret";
  const sha256 = "sha256=" + crypto.createHmac("sha256", secret).update(body).digest("hex");
  const sha1 = "sha1=" + crypto.createHmac("sha1", secret).update(body).digest("hex");
  const wrong = "sha1=" + crypto.createHmac("sha1", "wrong").update(body).digest("hex");
  assert.equal(ctx.verifyWebhookSignature(secret, sha256, body), true);
  assert.equal(ctx.verifyWebhookSignature(secret, sha1, body), true);
  assert.equal(ctx.verifyWebhookSignature(secret, wrong, body), false);
  assert.equal(ctx.verifyWebhookSignature(secret, "sha256=nothex", body), false);
});

test("Config 中的 GitHub App 凭据会传给 API 客户端", async () => {
  const ctx = load();
  const { privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const cfg = { githubAppPrivateKey: privateKey, githubAppId: "123", githubAppInstallationId: "456" };
  const logs = [];
  const mockCtx = { get: () => undefined, logger: logger(logs) };
  let fetchCount = 0;
  ctx.fetch = () => {
    fetchCount++;
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ token: "t" }) });
  };
  await ctx.createGithubApiClient(mockCtx, cfg).commentOnIssue("o", "r", 1, "hello");
  assert.equal(fetchCount, 2);
  assert.equal(logs.filter((l) => l.includes("missing")).length, 0);
});

test("REVIEW_TIMEOUT_MS 环境变量可覆盖默认超时", () => {
  assert.equal(vm.runInContext("REVIEW_TIMEOUT_MS", load()), 300000);
  assert.equal(vm.runInContext("REVIEW_TIMEOUT_MS", load({ REVIEW_TIMEOUT_MS: "60000" })), 60000);
  assert.equal(vm.runInContext("REVIEW_TIMEOUT_MS", load({ REVIEW_TIMEOUT_MS: "oops" })), 300000);
});

function mockAgentCtx(logs, whenIdle) {
  return {
    logger: logger(logs),
    get: (k) => k === "agents" ? {
      create: async () => ({ agent: {
        whenIdle: whenIdle || (() => new Promise(() => {})),
        session: { id: "s1" }, append: () => {},
      } }),
    } : k === "sessions" ? { flush: async () => {} }
      : k === "agentDefaultModel" ? { currentSelection: () => ({ provider: "p", model: "m" }) }
      : undefined,
  };
}

const ISSUE = {
  owner: "o", repo: "r", fullRepo: "o/r", issueNumber: 1,
  issueTitle: "t", issueBody: "", issueUrl: "", githubClient: {},
};

test("超时后不再打印 agent completed，且返回 session id", async () => {
  const ctx = load({ REVIEW_TIMEOUT_MS: "30" });
  const logs = [];
  const id = await ctx.spawnReviewAgent(mockAgentCtx(logs), ISSUE);
  assert.equal(id, "s1");
  assert.ok(logs.some((l) => l.includes("did not complete") || l.includes("timed out")));
  assert.ok(!logs.some((l) => l.includes("agent completed")));
});

test("正常完成时不留下未清理的超时定时器", async () => {
  const ctx = load({ REVIEW_TIMEOUT_MS: "30" });
  const logs = [];
  let cleared = 0;
  const origClear = ctx.clearTimeout;
  ctx.clearTimeout = (t) => { cleared++; return origClear(t); };
  await ctx.spawnReviewAgent(mockAgentCtx(logs, () => Promise.resolve()), ISSUE);
  assert.equal(cleared, 1);
  assert.ok(logs.some((l) => l.includes("agent completed")));
});
