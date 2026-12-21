/**
 * dsh-github-review — GitHub webhook receiver that spawns AI review agents
 * for opened issues.
 *
 * Registers:
 *   - An HTTP endpoint at `/api/github/webhooks` that accepts GitHub issue
 *     creation webhooks.
 *   - A model-facing tool `dsh-github-review` that manually triggers a review.
 *
 * When an issue is created, the plugin creates a fresh DSH session with full
 * permissions (`danger-full-access`) and workspace rooted at `~/`, then
 * instructs the AI to examine the issue, implement a fix if feasible (creating
 * a PR), or comment on the issue explaining why it cannot be done.
 *
 * @module dsh-github-review
 */

import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { homedir } from "node:os";
import { Service } from "@deepseek-ai/cordis";
import z from "@deepseek-ai/schemastery";
import { createUserMessage } from "@deepseek-ai/dsh-llm";
import { SessionId } from "@deepseek-ai/dsh-session";
import { defineTool } from "@deepseek-ai/dsh-tools";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** Maximum allowed webhook request body size (256 KB).
 *  GitHub webhook payloads are typically < 32 KB; 256 KB provides ample
 *  headroom while preventing OOM from oversized requests (CWE-770). */
const MAX_WEBHOOK_BODY_SIZE = 256 * 1024;

/** Review agent execution timeout (default 5 minutes). Prevents agent from hanging indefinitely.
 *  `.env.example` documents REVIEW_TIMEOUT_MS; the env var was previously ignored. */
/** Node.js setTimeout 会把超过 2^31-1 ms 的 delay 钳成 1 ms。 */
const MAX_TIMER_DELAY_MS = 2147483647;

function envTimeoutMs() {
  const raw = Number(process.env.REVIEW_TIMEOUT_MS);
  // 超限值必须封顶，否则会变成 1ms、agent 刚启动就被判超时。
  return Number.isFinite(raw) && raw > 0
    ? Math.min(raw, MAX_TIMER_DELAY_MS)
    : 5 * 60 * 1000;
}
const REVIEW_TIMEOUT_MS = envTimeoutMs();


// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

const Config = z.object({
  /** GitHub secret for webhook signature verification. Optional; when absent
   *  all requests are accepted without verification. */
  githubSecret: z.string().optional(),
  /** Path to the GitHub app private key (PEM). Required for API access. */
  githubAppPrivateKey: z.string().optional(),
  /** GitHub App installation ID. Required for API access. */
  githubAppInstallationId: z.string().optional(),
  /** GitHub App ID. Required for API access. */
  githubAppId: z.string().optional(),
});

// ---------------------------------------------------------------------------
// GitHub webhook payload types
// ---------------------------------------------------------------------------

/** Minimal shape of a GitHub issues webhook payload (action: opened). */
function isIssuesOpenedPayload(payload) {
  return (
    payload?.action === "opened" &&
    payload?.issue?.number != null &&
    payload?.issue?.title != null &&
    payload?.repository?.full_name != null
  );
}

// ---------------------------------------------------------------------------
// Webhook signature verification
// ---------------------------------------------------------------------------

/**
 * Verify the GitHub webhook HMAC-SHA256 signature.
 *
 * @param secret - The webhook secret configured in GitHub.
 * @param signature - The value of the `X-Hub-Signature-256` header (format: `sha256=<hex>`).
 * @param body - The raw request body string.
 * @returns `true` if the signature is valid, `false` otherwise.
 */
function verifyWebhookSignature(secret, signature, body) {
  // X-Hub-Signature-256 是 sha256=<hex>；旧 X-Hub-Signature 是 sha1=<hex>。
  // 此前 handler 会回退读取旧头，但本函数只接受 sha256= 前缀，导致合法的
  // 旧头请求一律 403。按前缀选算法，并拒绝非法 hex。
  const match = /^(sha256|sha1)=([0-9a-fA-F]+)$/.exec(signature || "");
  if (!match) {
    return false;
  }
  const algorithm = match[1] === "sha1" ? "sha1" : "sha256";
  const expected = createHmac(algorithm, secret).update(body).digest("hex");
  const received = match[2];
  // Use timing-safe comparison to prevent timing attacks
  const expectedBuf = Buffer.from(expected, "hex");
  const receivedBuf = Buffer.from(received, "hex");
  if (expectedBuf.length !== receivedBuf.length) {
    return false;
  }
  return timingSafeEqual(expectedBuf, receivedBuf);
}

// ---------------------------------------------------------------------------
// GitHub API helpers
// ---------------------------------------------------------------------------

/**
 * Generate a JWT for GitHub App authentication.
 * @param privateKey - PEM-encoded private key string.
 * @param appId - GitHub App ID.
 * @returns JWT token.
 */
/** Convert standard base64 to base64url (RFC 7515 §2): +→-, /→_, strip = */
function toBase64Url(b64) {
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function createAppJwt(privateKey, appId) {
  const now = Math.floor(Date.now() / 1000);
  // GitHub App JWT 要求 iat 不能是未来时间；本机时钟略快于 GitHub 服务器时，
  // 用当前秒作 iat 会让 installation token 请求返回 401。按官方建议预留 60 秒偏差，
  // exp 仍以 iat 为基准取 10 分钟上限。
  const issuedAt = now - 60;
  const b64 = (obj) => Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
  const header = toBase64Url(b64({ alg: "RS256", typ: "JWT" }));
  const payload = toBase64Url(b64({
    iat: issuedAt,
    exp: issuedAt + 600, // 10 minutes
    iss: appId,
  }));
  const signedInput = `${header}.${payload}`;

  // 原实现用 WebCrypto 的 importKey("pkcs8", ..., { name: "RS256" })：
  // 1) "RS256" 是 JWA 名称，WebCrypto 只认 "RSASSA-PKCS1-v1_5"，
  //    importKey / sign 都会抛 NotSupportedError；
  // 2) GitHub App 下发的是 PKCS#1 的 "-----BEGIN RSA PRIVATE KEY-----"，
  //    用 "pkcs8" 导入也会失败。
  // 改用 node:crypto 的 createSign，PKCS#1 与 PKCS#8 的 PEM 都支持，
  // 签名结果与 RSASSA-PKCS1-v1_5 + SHA-256 等价。
  const crypto = await import("node:crypto");
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signedInput);
  signer.end();
  const signature = signer.sign(privateKey);
  return `${signedInput}.${toBase64Url(signature.toString("base64"))}`;
}

/**
 * Create a GitHub API request handler authenticated as the app.
 * @param ctx - Cordis context.
 */
function createGithubApiClient(ctx, cfg = {}) {
  // Config.parse() 校验了 githubAppPrivateKey / AppId / InstallationId，
  // 但此前客户端只查 ctx.get() 与环境变量，配置里的三个字段永远读不到，
  // 于是 commentOnIssue 总是 "missing GitHub app credentials" 而跳过评论。
  // 空串也要当作「没配置」，否则会挡住 context / env 中的有效凭据。
  const pick = (...values) => values.find((v) => typeof v === "string" && v.length > 0) || "";
  let privateKey = pick(
    cfg.githubAppPrivateKey, ctx.get("githubAppPrivateKey"), process.env.GITHUB_APP_PRIVATE_KEY
  );
  const appId = pick(cfg.githubAppId, ctx.get("githubAppId"), process.env.GITHUB_APP_ID);
  const installationId = pick(
    cfg.githubAppInstallationId, ctx.get("githubAppInstallationId"),
    process.env.GITHUB_APP_INSTALLATION_ID
  );
  // 文档允许把 githubAppPrivateKey 配成 PEM 文件路径，而 createAppJwt 需要 PEM 内容。
  if (privateKey && !privateKey.includes("-----BEGIN")) {
    try {
      if (existsSync(privateKey)) {
        privateKey = readFileSync(privateKey, "utf8");
      } else {
        ctx.logger.warn("github-review: GitHub app private key file not found");
        privateKey = "";
      }
    } catch (err) {
      ctx.logger.warn(`github-review: cannot read private key file: ${err.message}`);
      privateKey = "";
    }
  }

  return {
    /**
     * POST a comment to an issue.
     * @param owner - repo owner.
     * @param repo - repo name.
     * @param issueNumber - issue number.
     * @param body - comment text.
     */
    async commentOnIssue(owner, repo, issueNumber, body) {
      if (!privateKey || !appId || !installationId) {
        ctx.logger.warn(
          "github-review: missing GitHub app credentials, skipping API comment"
        );
        return;
      }
      try {
        const jwt = await createAppJwt(privateKey, appId);
        const installRes = await fetch(
          `https://api.github.com/app/installations/${installationId}/access_tokens`,
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${jwt}`,
              Accept: "application/vnd.github.v3+json",
              "Content-Type": "application/json",
            },
          }
        );
        if (!installRes.ok) {
          ctx.logger.error(
            `github-review: failed to get install token: ${installRes.status}`
          );
          return;
        }
        const { token } = await installRes.json();

        const commentRes = await fetch(
          `https://api.github.com/repos/${owner}/${repo}/issues/${issueNumber}/comments`,
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${token}`,
              Accept: "application/vnd.github.v3+json",
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ body }),
          }
        );
        if (!commentRes.ok) {
          ctx.logger.error(
            `github-review: failed to post comment: ${commentRes.status}`
          );
        } else {
          ctx.logger.info("github-review: comment posted successfully");
        }
      } catch (err) {
        ctx.logger.error(`github-review: error posting comment: ${err.message}`);
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Apply
// ---------------------------------------------------------------------------

/**
 * Main entry point for the dsh-github-review bundle.
 *
 * Registers the GitHub webhook HTTP endpoint and a model-facing tool.
 *
 * @param ctx - Cordis context.
 * @param config - validated plugin config.
 * @returns disposer.
 */
function apply(ctx, config) {
  const cfg = Config.parse(config);
  const githubClient = createGithubApiClient(ctx, cfg);
  const logger = ctx.logger ?? console;

  // ------------------------------------------------------------------
  // GitHub webhook endpoint: POST /api/github/webhooks
  // ------------------------------------------------------------------
  ctx.effect(() => {
    const dispose = ctx.webServer.register({
      kind: "exact",
      path: "/api/github/webhooks",
      handler: async (req, res) => {
        if (req.method !== "POST") {
          res.writeHead(405, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Method not allowed" }));
          return;
        }

        // 必须按 Buffer 累积原始字节：HMAC 签名是对原始请求体字节计算的。
        // 之前用 body += chunk（字符串累积）会把跨 chunk 被截断的多字节 UTF-8
        // 字符替换为 U+FFFD，重新编码后字节变化，导致 GitHub 签名校验间歇性失败。
        const bodyChunks = [];
        let bodyByteLen = 0;
        for await (const chunk of req) {
          bodyChunks.push(chunk);
          bodyByteLen += chunk.length;
          if (bodyByteLen > MAX_WEBHOOK_BODY_SIZE) {
            res.writeHead(413, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Payload too large" }));
            return;
          }
        }
        const rawBody = Buffer.concat(bodyChunks);

        // Verify webhook signature if secret is configured
        if (cfg.githubSecret) {
          const signature =
            req.headers["x-hub-signature-256"] ??
            req.headers["x-hub-signature"];
          if (!signature) {
            logger.warn("github-review: webhook request missing signature header");
            res.writeHead(401, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Missing signature" }));
            return;
          }
          if (!verifyWebhookSignature(cfg.githubSecret, signature, rawBody)) {
            logger.warn("github-review: webhook signature verification failed");
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Invalid signature" }));
            return;
          }
          logger.debug("github-review: webhook signature verified");
        }

        let payload;
        try {
          payload = JSON.parse(rawBody.toString("utf-8"));
        } catch {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Invalid JSON" }));
          return;
        }

        const event = req.headers["x-github-event"] ?? "unknown";

        if (event === "issues" && isIssuesOpenedPayload(payload)) {
          const issue = payload.issue;
          const repo = payload.repository;
          const owner = repo.owner?.login ?? repo.full_name.split("/")[0];
          const repoName = repo.name ?? repo.full_name.split("/")[1];

          logger.info(
            `github-review: issue #${issue.number} opened in ${repo.full_name}: ${issue.title}`
          );

          spawnReviewAgent(ctx, {
            owner,
            repo: repoName,
            fullRepo: repo.full_name,
            issueNumber: issue.number,
            issueTitle: issue.title,
            issueBody: sanitizeIssueBody(issue.body ?? ""),
            issueUrl: issue.html_url ?? "",
            githubClient,
          }).catch((err) => {
            logger.error(`github-review: failed to spawn review agent: ${err.message}`);
          });

          res.writeHead(202, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ received: true }));
        } else {
          logger.debug(`github-review: ignoring event=${event}`);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ received: false, reason: "not an opened issue" }));
        }
      },
    });
    return dispose;
  }, "github-webhook: register endpoint");

  // ------------------------------------------------------------------
  // Model-facing tool: dsh-github-review
  // ------------------------------------------------------------------
  ctx.tools.register(
    defineTool({
      name: "dsh-github-review",
      description:
        "Review a GitHub issue and spawn an AI agent to evaluate whether " +
        "the requested change is implementable. The agent will clone the " +
        "repository, attempt the change, and either create a PR or comment " +
        "on the issue explaining why it cannot be done. This runs with " +
        "full permissions in an isolated session with no human intervention.",
      parameters: {
        repo_full_name: {
          type: "string",
          required: true,
          description: "Full repository name (owner/repo), e.g. 'facebook/react'",
        },
        issue_number: {
          type: "number",
          required: true,
          description: "GitHub issue number",
        },
        issue_title: {
          type: "string",
          required: true,
          description: "GitHub issue title",
        },
        issue_body: {
          type: "string",
          required: false,
          description: "GitHub issue body/description",
        },
      },
      output: {
        schema: {
          type: "object",
          additionalProperties: false,
          properties: {
            session_id: { type: "string", required: true },
            status: {
              type: "string",
              enum: ["queued", "error"],
              required: true,
            },
          },
        },
        render: (_args, value) => [{ type: "text", text: JSON.stringify(value, null, 2) }],
      },
      async execute(args) {
        const owner = args.repo_full_name.split("/")[0];
        const repoName = args.repo_full_name.split("/")[1];

        logger.info(
          `github-review: manual trigger — issue #${args.issue_number} in ${args.repo_full_name}`
        );

        const sessionId = await spawnReviewAgent(ctx, {
          owner,
          repo: repoName,
          fullRepo: args.repo_full_name,
          issueNumber: args.issue_number,
          issueTitle: args.issue_title,
          issueBody: sanitizeIssueBody(args.issue_body ?? ""),
          issueUrl: `https://github.com/${args.repo_full_name}/issues/${args.issue_number}`,
          githubClient,
        });

        return { session_id: sessionId, status: "queued" };
      },
    })
  );

  return () => {};
}

// ---------------------------------------------------------------------------
// Agent spawner
// ---------------------------------------------------------------------------

/** 超时后尽力取消 agent，避免它继续改 session 或产生外部副作用。 */
async function stopAgent(handle) {
  const agent = handle && handle.agent;
  if (!agent) return false;
  const candidates = [
    [agent, agent.stop], [agent, agent.cancel], [agent, agent.abort],
    [handle, handle.stop], [handle, handle.cancel],
  ];
  for (const [owner, fn] of candidates) {
    if (typeof fn !== "function") continue;
    try {
      await fn.call(owner);
      return true;
    } catch {
      // 换下一个可用的取消入口
    }
  }
  return false;
}

/**
 * Spawn a review agent for a GitHub issue.
 *
 * Creates a new DSH session with:
 *   - workspace (cwd) set to `~/`
 *   - sandbox mode set to `danger-full-access`
 *   - full permissions, general mode
 *   - no human intervention
 *
 * @param ctx - Cordis context.
 * @param issue - issue details.
 */
async function spawnReviewAgent(ctx, issue) {
  const logger = ctx.logger ?? console;
  const agents = ctx.get("agents");
  const sessions = ctx.get("sessions");
  const defaultModel = ctx.get("agentDefaultModel");

  if (!agents || !sessions || !defaultModel) {
    throw new Error(
      "github-review: required services not available (agents, sessions, agentDefaultModel)"
    );
  }

  const selection = defaultModel.currentSelection();
  const sessionId = SessionId(`session-github-review-${randomUUID()}`);

  logger.info(
    `github-review: spawning agent for issue #${issue.issueNumber} in ${issue.fullRepo}`
  );

  const handle = await agents.create({
    sessionId,
    meta: {
      // path.resolve() does NOT expand a leading "~"; resolve("~/") would
      // produce "<cwd>/~" (a literal directory named "~") instead of the
      // user's home directory. Use os.homedir() to honor the documented
      // intent of rooting the workspace at the home directory.
      cwd: resolve(homedir()),
      agentPreset: "standard",
    },
    agentOptions: {
      provider: selection.provider,
      model: selection.model,
      maxTokens: 16384,
    },
    setup: (agentCtx) => {
      // ⚠️ SECURITY WARNING (CWE-250): danger-full-access grants the review
      // agent unrestricted file system, network, and command execution
      // permissions. A malicious issue body could attempt prompt injection to
      // trick the agent into executing harmful commands (e.g., deleting files,
      // exfiltrating secrets). Consider restricting to a narrower sandbox mode
      // if the review scope allows, or add input sanitisation for issue bodies.
      // Set sandbox to danger-full-access for this session
      agentCtx.session.append("sandbox/mode", { mode: "danger-full-access" });

      // Build the review prompt
      const prompt = buildReviewPrompt(issue);

      // Inject the user message to kick off the agent
      agentCtx.session.append(
        "user/message",
        createUserMessage({
          content: [{ type: "text", text: prompt }],
          source: { kind: "user" },
        }),
        { surfaceOp: "append" }
      );
    },
  });

  logger.info(
    `github-review: agent spawned with session ${handle.agent.session.id}`
  );

  // Wait for the agent to finish its work, with a timeout to prevent
  // indefinite hanging if the agent gets stuck (CWE-400).
  let timerId;
  const timeoutError = new Error(`Agent timed out after ${REVIEW_TIMEOUT_MS / 1000}s`);
  const idleTimeout = new Promise((_, reject) => {
    timerId = setTimeout(() => reject(timeoutError), REVIEW_TIMEOUT_MS);
  });

  let timedOut = false;
  try {
    await Promise.race([handle.agent.whenIdle(), idleTimeout]);
  } catch (err) {
    if (err === timeoutError) {
      timedOut = true;
      // 必须在 flush 之前停掉 agent，否则重试会与仍在跑的旧 agent 重叠。
      await stopAgent(handle);
      logger.error(
        `github-review: agent for issue #${issue.issueNumber} did not complete: ${err.message}`,
      );
    } else {
      // whenIdle() 自身失败不是超时，不能误报成 timed out。
      logger.error(
        `github-review: agent for issue #${issue.issueNumber} failed: ${err.message}`,
      );
    }
  } finally {
    // 不清理定时器会让 Service Worker 在正常完成后仍被挂住整整一个超时周期
    clearTimeout(timerId);
  }

  // Flush session persistence (even after a timeout, keep whatever was done)
  await sessions.flush(handle.agent.session);

  logger.info(
    timedOut
      ? `github-review: agent timed out for issue #${issue.issueNumber}`
      : `github-review: agent completed for issue #${issue.issueNumber}`
  );
  return handle.agent.session.id;
}

// ---------------------------------------------------------------------------
// Issue body sanitization
// ---------------------------------------------------------------------------

/** Maximum characters allowed in issue body for the prompt (prevents prompt stuffing). */
const MAX_ISSUE_BODY_CHARS = 4000;

/**
 * Sanitize the issue body to mitigate prompt injection risk.
 *
 * - Truncates overly long bodies to prevent prompt stuffing (CWE-770)
 * - Strips backtick-fenced blocks that could mimic system instructions
 * - Removes null bytes and control characters
 *
 * @security This is a defense-in-depth measure. The primary mitigation is
 *   the sandboxed execution environment. Full elimination of prompt injection
 *   requires model-level robustness.
 *
 * @param body - Raw issue body text.
 * @returns Sanitized body safe for inclusion in agent prompts.
 */
function sanitizeIssueBody(body) {
  if (!body) return "";

  // Remove null bytes and non-printable control characters (keep \n, \r, \t)
  let cleaned = body.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "");

  // Strip fenced code blocks that could mimic system instructions
  cleaned = cleaned.replace(/```[\s\S]*?```/g, "[code block removed for security]");

  // Truncate to prevent prompt stuffing
  if (cleaned.length > MAX_ISSUE_BODY_CHARS) {
    cleaned = cleaned.slice(0, MAX_ISSUE_BODY_CHARS) + "\n\n[... body truncated for security ...]";
  }

  return cleaned;
}

// ---------------------------------------------------------------------------
// Prompt builder
// ---------------------------------------------------------------------------

/**
 * Build the system prompt for the review agent.
 *
 * The agent is instructed to:
 *   1. Clone the target repository
 *   2. Read the issue title and body
 *   3. Assess whether the requested change is implementable
 *   4. If yes: implement the change and create a PR
 *   5. If no: comment on the issue explaining why
 *
 * @param issue - issue details.
 * @returns the prompt string.
 */
function buildReviewPrompt(issue) {
  return [
    `You have been assigned to review and potentially implement the following GitHub issue.`,
    ``,
    `**Repository:** \`${issue.fullRepo}\``,
    `**Issue #${issue.issueNumber}:** ${issue.issueTitle}`,
    issue.issueBody ? `**Issue Body:**\n\`\`\`\n${issue.issueBody}\n\`\`\`` : "",
    issue.issueUrl ? `**Issue URL:** ${issue.issueUrl}` : "",
    ``,
    `**Your task:**`,
    `1. Clone the repository at \`https://github.com/${issue.fullRepo}.git\` into a temporary directory under \`~/\`.`,
    `2. Read the issue carefully and understand the requested change.`,
    `3. Assess whether the change is technically feasible and appropriate.`,
    `4. **If implementable:**`,
    `   - Make the necessary code changes`,
    `   - Run any relevant tests`,
    `   - Create a new branch`,
    `   - Commit your changes with a descriptive message`,
    `   - Push the branch and create a Pull Request targeting the default branch`,
    `   - Report the PR URL`,
    `5. **If NOT implementable:**`,
    `   - Explain clearly why the requested change cannot be made`,
    `   - Use the \`dsh-github-review\` tool or make an HTTP request to post a comment on the issue explaining your reasoning`,
    `   - The comment should be helpful and specific`,
    ``,
    `**Important constraints:**`,
    `- You have full permissions (danger-full-access) — you can run any command needed.`,
    `- This session runs with NO human intervention. Complete the task autonomously.`,
    `- Follow the repository's existing coding conventions and style.`,
    `- If the repository uses a specific build system, follow its conventions.`,
    `- Always create a proper branch and PR, never push directly to main/master.`,
    ``,
    `Begin by cloning the repository and reading the issue.`,
  ].join("\n").trim();
}

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

const name = "github-webhook";
const inject = ["webServer", "agents", "sessions", "agentDefaultModel", "tools"];

export { Config, apply, inject, name };
