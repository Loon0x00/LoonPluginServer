import { verifyAssertion, verifyAttestation } from "./appattest.mjs";
import { base64, fromBase64, hex, sealFile, serverKeys, sha256, signChallenge, validRecipient, verifyChallenge } from "./crypto.mjs";
import pluginListHTML from "./plugin-list.html";

const plugins = new Map(__LOON_PLUGIN_CATALOG__.map((plugin) => [plugin.path, plugin]));
const maxPluginBytes = 25 << 20;
const socketPath = "/v1/plugins/download/ws";
const registrationChallenge = "/v1/app-attest/challenge";
const registration = "/v1/app-attest/register";
const downloadChallenge = "/v1/plugins/download/challenge";
const registerAction = "app-attest-register";
const downloadAction = "plugin-download";
const noStore = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const maxRequestBytes = 96 << 10;
let cachedKeys;

/** 用现有 v1 客户端可识别的状态和错误码结束一次协议操作。 */
class ProtocolError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
  }
}

/** 创建普通 HTTPS 请求和 WebSocket 命令共用的 JSON 应答。 */
function json(status, body, headers = {}) {
  return Response.json(body, { status, headers: { ...noStore, ...headers } });
}

/** 将插件元数据和 URL 转义后再放入 HTML。value 是要显示的原始文本。 */
function htmlText(value) {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

/** 返回公开插件列表。request 用于处理 HEAD，url 用于生成当前域名下的下载地址。 */
function pluginList(request, url) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return json(405, { error: "method_not_allowed" }, { Allow: "GET, HEAD" });
  }
  const body = request.method === "HEAD" ? null : pluginListHTML.replace("<!-- PLUGINS -->", () => {
    return Array.from(plugins.values(), (plugin) => {
      const name = htmlText(plugin.name);
      const downloadURL = htmlText(new URL(plugin.path, url.origin).href);
      return `<li><h2>${name}</h2>
        ${plugin.author ? `<p class="author">作者 ${htmlText(plugin.author)}</p>` : ""}
        ${plugin.description ? `<p>${htmlText(plugin.description)}</p>` : ""}
        <div class="download">
          <input aria-label="${name} 下载 URL" type="url" value="${downloadURL}" readonly>
          <button type="button">复制下载 URL</button>
        </div><p class="copy-status" role="status"></p></li>`;
    }).join("") || "<li>暂无已发布插件。</li>";
  });
  return new Response(body, { headers: { ...noStore, "Content-Type": "text/html; charset=utf-8" } });
}

/** 检查 D1 绑定和下载授权表。db 是当前环境的 DB 绑定。 */
async function databaseHealth(db) {
  if (!db) return json(503, { ok: false, status: "binding_missing" });
  try {
    const row = await db.prepare(`SELECT count(*) AS total FROM sqlite_schema
      WHERE (type = 'table' AND name IN ('app_attest_keys', 'used_download_challenges'))
        OR (type = 'trigger' AND name = 'consume_download_challenge')`).first();
    return row.total === 3 ? json(200, { ok: true, database: "d1" }) : json(503, { ok: false, status: "schema_missing" });
  } catch {
    return json(503, { ok: false, status: "query_failed" });
  }
}

/** 返回公开协议错误，内部异常只留下不含证明内容的错误类型。 */
function errorReply(error) {
  if (error instanceof ProtocolError) return json(error.status, { error: error.message });
  console.error("Pages v1 request failed", error?.name ?? "Error");
  return json(503, { error: "server_unavailable" });
}

/** 限制 HTTP 回退路径可读取的 JSON 字节数。 */
async function readHTTPBody(request) {
  if (!request.body) throw new ProtocolError(400, "invalid_json");
  const reader = request.body.getReader();
  const bytes = new Uint8Array(maxRequestBytes);
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.length > bytes.length) {
        await reader.cancel();
        throw new ProtocolError(413, "request_too_large");
      }
      bytes.set(value, size);
      size += value.length;
    }
  } finally {
    reader.releaseLock();
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, size)));
  } catch {
    throw new ProtocolError(400, "invalid_json");
  }
}

/** 由本次部署的 Secret 获取固定的服务端公钥及挑战签发密钥。 */
function getKeys(secret) {
  if (!secret) throw new ProtocolError(503, "server_secret_missing");
  if (cachedKeys?.secret !== secret) cachedKeys = { secret, keys: serverKeys(secret) };
  return cachedKeys.keys;
}

/** 从 context 的 Pages 内部资源读取 plugin，校验实际文件与发布清单一致。 */
async function readPlugin(plugin, context) {
  const asset = await context.env.ASSETS.fetch(new Request(new URL(plugin.assetPath, context.origin)));
  if (asset.status !== 200) throw new ProtocolError(503, "plugin_asset_missing");
  const data = new Uint8Array(await asset.arrayBuffer());
  if (data.length !== plugin.size || data.length > maxPluginBytes || hex(await sha256(data)) !== plugin.sha256) {
    throw new ProtocolError(503, "plugin_asset_mismatch");
  }
  return data;
}

/** 读取当前仍启用的 App Attest 登记记录。 */
async function lookupKey(db, keyID) {
  const key = await db.prepare("SELECT app_id, public_key, counter, active FROM app_attest_keys WHERE key_id = ?")
    .bind(keyID).first();
  if (!key) throw new ProtocolError(401, "key_unregistered");
  if (key.active !== 1) throw new ProtocolError(403, "key_disabled");
  return key;
}

/** 检查下载端的固定长度 Base64 字段。 */
function checkedBase64(value, urlSafe, size, errorCode) {
  try {
    return fromBase64(value, urlSafe, size);
  } catch {
    throw new ProtocolError(400, errorCode);
  }
}

/** 签发用途、域名、连接、设备和插件版本都绑定的 v1 挑战。 */
async function issueChallenge(body, action, context) {
  checkedBase64(body.keyId, false, 32, "invalid_key_id");
  if (typeof body.appBuild !== "string" || !/^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/.test(body.appBuild)) {
    throw new ProtocolError(400, "invalid_app_build");
  }
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    v: 1, action, challengeId: base64(crypto.getRandomValues(new Uint8Array(32)), true), origin: context.origin,
    keyId: body.keyId, appBuild: body.appBuild, issuedAt: now, expiresAt: now + (action === registerAction ? 300 : 60),
    connection: context.connection,
  };
  if (action === downloadAction) {
    const plugin = plugins.get(body.path);
    if (!plugin || (body.cachedSHA256 !== undefined &&
        (typeof body.cachedSHA256 !== "string" || !/^[a-f0-9]{64}$/.test(body.cachedSHA256)))) {
      throw new ProtocolError(400, "invalid_download_request");
    }
    const recipient = checkedBase64(body.recipientPublicKey, true, 32, "invalid_download_request");
    if (!validRecipient(recipient)) throw new ProtocolError(400, "invalid_download_request");
    await lookupKey(context.env.DB, body.keyId);
    Object.assign(claims, {
      path: plugin.path, sha256: plugin.sha256, size: plugin.size, pluginFormat: plugin.pluginFormat,
      notModified: body.cachedSHA256 === plugin.sha256, recipientPublicKey: body.recipientPublicKey,
      serverKeyId: context.keys.serverKeyId,
    });
  }
  return json(200, { challenge: await signChallenge(claims, context.keys.challengeKey) });
}

/** 验签前核对挑战令牌并限制证明大小。 */
async function readProof(body, action, context) {
  let challenge;
  try {
    challenge = await verifyChallenge(body.challenge, context.keys.challengeKey, action,
      context.origin, context.connection, Math.floor(Date.now() / 1000));
  } catch {
    throw new ProtocolError(400, "invalid_or_expired_challenge");
  }
  const proof = checkedBase64(body.proof, true, undefined, "invalid_proof_encoding");
  if (proof.length > (action === registerAction ? 65536 : 4096)) throw new ProtocolError(400, "invalid_proof_encoding");
  return { ...challenge, proof };
}

/** 注册只接受 Apple 生产设备证明，重复登记不会把计数器重置。 */
async function register(body, context) {
  const { claims, digest, proof } = await readProof(body, registerAction, context);
  let key;
  try {
    key = await verifyAttestation(proof, fromBase64(claims.keyId, false, 32), digest, claims.appBuild);
  } catch (error) {
    console.debug("Pages App Attest registration rejected", error?.message?.match(/^[a-z_]+$/)?.[0] ?? "invalid_proof");
    throw new ProtocolError(403, "invalid_app_attest_proof");
  }
  const result = await context.env.DB.prepare(`INSERT INTO app_attest_keys
    (key_id, app_id, public_key, counter, active, registered_at)
    SELECT ?, ?, ?, 0, 1, unixepoch() WHERE unixepoch() < ?
    ON CONFLICT(key_id) DO NOTHING`).bind(claims.keyId, key.appID, key.publicKey.slice().buffer, claims.expiresAt).run();
  if (result.meta.changes !== 1) {
    if (claims.expiresAt <= Math.floor(Date.now() / 1000)) throw new ProtocolError(400, "invalid_or_expired_challenge");
    throw new ProtocolError(409, "key_already_registered");
  }
  return new Response(null, { status: 204, headers: noStore });
}

/** 校验 body 中的断言和目标 plugin，消费挑战后通过 context 加密响应。 */
async function download(body, plugin, context) {
  const { claims, digest, proof } = await readProof(body, downloadAction, context);
  if (claims.path !== plugin.path || claims.serverKeyId !== context.keys.serverKeyId) {
    throw new ProtocolError(403, "challenge_target_mismatch");
  }
  if (plugin.sha256 !== claims.sha256 || plugin.size !== claims.size || plugin.pluginFormat !== claims.pluginFormat) {
    throw new ProtocolError(409, "plugin_changed");
  }
  const key = await lookupKey(context.env.DB, claims.keyId);
  let counter;
  try {
    counter = await verifyAssertion(proof, key, digest, claims.appBuild);
  } catch (error) {
    console.debug("Pages App Attest assertion rejected", error?.message?.match(/^[a-z_]+$/)?.[0] ?? "invalid_proof");
    throw new ProtocolError(403, "invalid_app_attest_proof");
  }
  if (counter <= key.counter) throw new ProtocolError(409, "replay");
  const data = claims.notModified ? new Uint8Array(0) : await readPlugin(plugin, context);
  try {
    await context.env.DB.prepare(`INSERT INTO used_download_challenges
      (challenge_id, key_id, counter, expires_at) VALUES (?, ?, ?, ?)`)
      .bind(claims.challengeId, claims.keyId, counter, claims.expiresAt).run();
  } catch (error) {
    if (/download_authorization_rejected|UNIQUE constraint failed: used_download_challenges\.challenge_id/.test(error?.message ?? "")) {
      if (claims.expiresAt <= Math.floor(Date.now() / 1000)) throw new ProtocolError(400, "invalid_or_expired_challenge");
      throw new ProtocolError(409, "replay");
    }
    throw error;
  }
  return sealFile(data, digest, claims.recipientPublicKey, context.keys);
}

/** 分发 HTTP 和 WebSocket 共用的授权入口。 */
async function handle(path, body, context) {
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new ProtocolError(400, "invalid_json");
  if (path === registrationChallenge) return issueChallenge(body, registerAction, context);
  if (path === registration) return register(body, context);
  if (path === downloadChallenge) return issueChallenge(body, downloadAction, context);
  const plugin = plugins.get(path);
  if (plugin) return download(body, plugin, context);
  throw new ProtocolError(404, "plugin_not_found");
}

/** 在一个 WebSocket 上顺序执行注册、挑战与下载，避免多次并发处理一条连接。 */
function startSocket(request, context) {
  if (request.method !== "GET" || request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return new Response("WebSocket required", { status: 426, headers: noStore });
  }
  const suppliedOrigin = request.headers.get("Origin");
  if (suppliedOrigin && suppliedOrigin !== context.origin) return json(403, { error: "origin_mismatch" });
  context.connection = base64(crypto.getRandomValues(new Uint8Array(32)), true);
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();
  let working = false;
  server.addEventListener("message", async ({ data }) => {
    if (working || typeof data !== "string" || data.length > maxRequestBytes) {
      server.close(1008);
      return;
    }
    working = true;
    try {
      let result;
      try {
        let message;
        try { message = JSON.parse(data); } catch { throw new ProtocolError(400, "invalid_websocket_message"); }
        result = await handle(message?.path, message?.body, context);
      } catch (error) {
        result = errorReply(error);
      }
      if (server.readyState === 1) {
        if (result instanceof Uint8Array) {
          server.send(result);
        } else {
          const reply = result.status === 204 ? { status: 204 } : { status: result.status, body: await result.json() };
          if (server.readyState === 1) server.send(JSON.stringify(reply));
        }
      }
    } finally {
      working = false;
    }
  });
  return new Response(null, { status: 101, webSocket: client });
}

/** 提供公开列表和 v1 发现接口，内部资产只通过授权下载读取。 */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/") return pluginList(request, url);
    if (request.method === "GET" && url.pathname === "/health") return json(200, { ok: true, service: "loon-plugin-server-pages" });
    if (request.method === "GET" && url.pathname === "/db-health") return databaseHealth(env.DB);
    const plugin = plugins.get(url.pathname);
    if (url.search || (!plugin && ![socketPath, registrationChallenge, registration, downloadChallenge].includes(url.pathname))) {
      return json(404, { error: "not_found" });
    }
    try {
      const keys = await getKeys(env.LOON_SERVER_SECRET);
      const context = { env, keys, origin: url.origin, connection: null };
      if (url.pathname === socketPath) return startSocket(request, context);
      if (plugin && (request.method === "GET" || request.method === "HEAD")) {
        return json(401, {
          error: "attestation_required", v: 1, origin: context.origin, path: plugin.path,
          registrationChallenge, registration, downloadChallenge, download: plugin.path,
          webSocket: socketPath, conditionalDownload: true, serverKeyId: keys.serverKeyId, serverPublicKey: keys.serverPublicKey,
        }, { "WWW-Authenticate": 'Loon-Attest realm="plugin-download", version="1"' });
      }
      if (request.method !== "POST") throw new ProtocolError(405, "method_not_allowed");
      const body = await readHTTPBody(request);
      const result = await handle(url.pathname, body, context);
      return result instanceof Uint8Array
        ? new Response(result, { headers: { ...noStore, "Content-Type": "application/vnd.loon.plugin-encrypted" } }) : result;
    } catch (error) {
      return errorReply(error);
    }
  },
};
