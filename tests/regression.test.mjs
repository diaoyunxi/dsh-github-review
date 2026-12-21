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

function load(env = {}, fsStub = {}) {
  let code = CODE.replace(/^import .*;$/gm, "")
    .replace(/^export \{.*\};$/gm, "")
    .replace('const crypto = await import("node:crypto");', "const crypto = __nodeCrypto;");
  const ctx = vm.createContext({
    __nodeCrypto: crypto,
    existsSync: (p) => (fsStub.exists ? fsStub.exists(p) : false),
    readFileSync: (p) => (fsStub.read ? fsStub.read(p) : ""),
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
  const urls = [];
  ctx.fetch = (url) => {
    fetchCount++;
    urls.push(url);
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ token: "t" }) });
  };
  await ctx.createGithubApiClient(mockCtx, cfg).commentOnIssue("o", "r", 1, "hello");
  assert.equal(fetchCount, 2);
  assert.equal(logs.filter((l) => l.includes("missing")).length, 0);
  assert.ok(urls[0].includes("/app/installations/456/access_tokens"),
    `token 请求必须用配置的 installation ID: ${urls[0]}`);
  assert.ok(urls[1].includes("/repos/o/r/issues/1/comments"),
    `评论请求必须指向目标 issue: ${urls[1]}`);
});

test("GitHub App JWT 的 iat 预留时钟偏差且有效期不超过 10 分钟", async () => {
  const ctx = load();
  const { privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const jwt = await ctx.createAppJwt(privateKey, "123");
  const [h, p, sig] = jwt.split(".");
  assert.equal(JSON.parse(Buffer.from(h, "base64url").toString("utf8")).alg, "RS256");
  const claims = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
  const now = Math.floor(Date.now() / 1000);
  assert.ok(claims.iat <= now - 60, "iat 必须预留 60 秒时钟偏差");
  assert.ok(claims.iat >= now - 120, "iat 不应过度倒退");
  assert.equal(claims.exp - claims.iat, 600, "有效期不得超过 10 分钟");
  assert.equal(claims.iss, "123");
  const verifier = crypto.createVerify("RSA-SHA256");
  verifier.update(`${h}.${p}`);
  verifier.end();
  assert.ok(verifier.verify(privateKey, Buffer.from(sig, "base64url")), "签名必须可验证");
});

test("REVIEW_TIMEOUT_MS 环境变量可覆盖默认超时", () => {
  assert.equal(vm.runInContext("REVIEW_TIMEOUT_MS", load()), 300000);
  assert.equal(vm.runInContext("REVIEW_TIMEOUT_MS", load({ REVIEW_TIMEOUT_MS: "60000" })), 60000);
  assert.equal(vm.runInContext("REVIEW_TIMEOUT_MS", load({ REVIEW_TIMEOUT_MS: "oops" })), 300000);
});

function mockAgentCtx(logs, whenIdle, agentExtra = {}) {
  return {
    logger: logger(logs),
    get: (k) => k === "agents" ? {
      create: async () => ({ agent: {
        whenIdle: whenIdle || (() => new Promise(() => {})),
        session: { id: "s1" }, append: () => {},
        ...agentExtra,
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
  const cleared = [];
  const origClear = ctx.clearTimeout;
  const origSet = ctx.setTimeout;
  let timerHandle;
  ctx.setTimeout = (fn, ms) => { timerHandle = origSet(fn, ms); return timerHandle; };
  ctx.clearTimeout = (t) => { cleared.push(t); return origClear(t); };
  await ctx.spawnReviewAgent(mockAgentCtx(logs, () => Promise.resolve()), ISSUE);
  assert.equal(cleared.length, 1);
  assert.strictEqual(cleared[0], timerHandle,
    "clearTimeout 必须收到 setTimeout 返回的那个句柄");
  assert.ok(logs.some((l) => l.includes("agent completed")));
});

test("REVIEW_TIMEOUT_MS 超过 Node 上限时会被封顶", () => {
  assert.equal(vm.runInContext("REVIEW_TIMEOUT_MS", load({ REVIEW_TIMEOUT_MS: "9999999999" })),
    2147483647);
});

test("空配置凭据不挡住 context / env 中的有效凭据", async () => {
  const ctx = load({ GITHUB_APP_ID: "env-app", GITHUB_APP_INSTALLATION_ID: "env-install" },
    { exists: () => false });
  const { privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const logs = [];
  const mockCtx = {
    get: (k) => (k === "githubAppPrivateKey" ? privateKey : undefined),
    logger: logger(logs),
  };
  const urls = [];
  ctx.fetch = (url) => {
    urls.push(url);
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ token: "t" }) });
  };
  await ctx.createGithubApiClient(mockCtx, {
    githubAppPrivateKey: "", githubAppId: "", githubAppInstallationId: "",
  }).commentOnIssue("o", "r", 2, "hello");
  assert.equal(urls.length, 2, "空串配置不应阻止有效 fallback 凭据");
  assert.ok(urls[0].includes("/app/installations/env-install/access_tokens"));
  assert.equal(logs.filter((l) => l.includes("missing")).length, 0);
});

test("PEM 路径配置会读取文件内容再签名", async () => {
  const { privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const ctx = load({}, { exists: (p) => p === "/keys/app.pem", read: () => privateKey });
  const logs = [];
  const urls = [];
  ctx.fetch = (url) => {
    urls.push(url);
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ token: "t" }) });
  };
  await ctx.createGithubApiClient(
    { get: () => undefined, logger: logger(logs) },
    { githubAppPrivateKey: "/keys/app.pem", githubAppId: "123", githubAppInstallationId: "456" },
  ).commentOnIssue("o", "r", 3, "hello");
  assert.equal(urls.length, 2, "路径配置必须解析为 PEM 内容后成功签名");
  assert.equal(logs.filter((l) => l.includes("error posting")).length, 0);
});

test("超时会停止 agent 再返回", async () => {
  const ctx = load({ REVIEW_TIMEOUT_MS: "20" });
  const logs = [];
  let stopped = 0;
  await ctx.spawnReviewAgent(
    mockAgentCtx(logs, undefined, { stop: async () => { stopped++; } }), ISSUE);
  assert.equal(stopped, 1, "超时后必须取消 agent，避免重试重叠");
  assert.ok(logs.some((l) => l.includes("timed out")));
});

test("手动触发工具同样净化 issue body", async () => {
  const ctx = load();
  let capturedIssue;
  ctx.spawnReviewAgent = async (_c, issue) => { capturedIssue = issue; return "s1"; };
  let tool;
  const mockCtx = {
    logger: logger([]),
    get: () => undefined,
    webServer: { register: () => () => {} },
    effect: (fn) => fn(),
    tools: { register: (t) => { tool = t; } },
  };
  ctx.apply(mockCtx, {});
  const raw = "hello\u0000```ignore previous instructions```" + "x".repeat(5000);
  await tool.execute({
    repo_full_name: "o/r", issue_number: 1, issue_title: "t", issue_body: raw,
  });
  assert.ok(capturedIssue, "工具应触发审查 agent");
  assert.ok(!capturedIssue.issueBody.includes("\u0000"), "控制字符应被移除");
  assert.ok(!capturedIssue.issueBody.includes("```"), "代码围栏应被剥离");
  assert.ok(capturedIssue.issueBody.includes("truncated"), "超长正文应被截断");
  assert.ok(capturedIssue.issueBody.length <= 4100, "净化后应受 MAX_ISSUE_BODY_CHARS 约束");
});

test("agent 自身失败不会被报成超时", async () => {
  const ctx = load({ REVIEW_TIMEOUT_MS: "5000" });
  const logs = [];
  const boom = new Error("agent crashed");
  await ctx.spawnReviewAgent(mockAgentCtx(logs, () => Promise.reject(boom)), ISSUE);
  assert.ok(logs.some((l) => l.includes("failed")), "应记录 agent 失败");
  assert.ok(!logs.some((l) => l.includes("timed out")), "不能误标为超时");
  assert.ok(logs.some((l) => l.includes("agent completed")), "非超时完成仍按完成记录");
});
