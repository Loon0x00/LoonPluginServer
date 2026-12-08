import { Aes256Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from "@hpke/core";
import { x25519 } from "@noble/curves/ed25519.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const challengeDomain = encoder.encode("LoonPluginServer/v1/challenge\0");
const fileDomain = encoder.encode("LoonPluginServer/v1/file\0");
const hpkeInfo = encoder.encode("LoonPluginServer/v1/file-key");
const suite = new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });

/** 拼接协议要求保持原样的字节。 */
export function concatBytes(...parts) {
  const bytes = new Uint8Array(parts.reduce((count, part) => count + part.byteLength, 0));
  let offset = 0;
  for (const part of parts) {
    bytes.set(part, offset);
    offset += part.byteLength;
  }
  return bytes;
}

/** 返回二进制字段的规范 Base64 编码。 */
export function base64(bytes, urlSafe = false) {
  let raw = "";
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    raw += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  }
  const encoded = btoa(raw);
  return urlSafe ? encoded.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "") : encoded;
}

/** 解码并复查 Base64 字段，拒绝别名及非预期长度。 */
export function fromBase64(value, urlSafe = false, length) {
  if (typeof value !== "string" || !value) throw new Error("invalid base64");
  const encoded = urlSafe ? value.replaceAll("-", "+").replaceAll("_", "/") : value;
  const bytes = Uint8Array.from(atob(encoded), (byte) => byte.charCodeAt(0));
  if (base64(bytes, urlSafe) !== value || (length !== undefined && bytes.length !== length)) {
    throw new Error("invalid base64");
  }
  return bytes;
}

/** 计算原始字节的 SHA-256。 */
export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

/** 将摘要转成客户端使用的小写十六进制。 */
export function hex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** 与 Go 验证器一样，用固定测试标量拒绝 X25519 的低阶输入。 */
export function validRecipient(bytes) {
  try {
    x25519.getSharedSecret(new Uint8Array(32), bytes);
    return true;
  } catch {
    return false;
  }
}

/** 从 Pages Secret 派生用途分离的挑战 HMAC 与固定 HPKE 发送方密钥。 */
export async function serverKeys(secret) {
  const seed = await crypto.subtle.importKey("raw", fromBase64(secret, false, 32), "HKDF", false, ["deriveBits"]);
  const derive = (info) => crypto.subtle.deriveBits({
    name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: encoder.encode(info),
  }, seed, 256);
  const [signingBytes, senderBytes] = await Promise.all([
    derive("LoonPluginServer/Pages/v1/challenge-secret"),
    derive("LoonPluginServer/Pages/v1/hpke-sender"),
  ]);
  const [challengeKey, sender] = await Promise.all([
    crypto.subtle.importKey("raw", signingBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]),
    suite.kem.deriveKeyPair(senderBytes),
  ]);
  const publicKey = new Uint8Array(await suite.kem.serializePublicKey(sender.publicKey));
  return { challengeKey, sender, serverKeyId: hex(await sha256(publicKey)), serverPublicKey: base64(publicKey, true) };
}

/** 用 v1 的 HMAC 对原始 JSON 签发短期挑战。 */
export async function signChallenge(claims, challengeKey) {
  const raw = encoder.encode(JSON.stringify(claims));
  const signature = await crypto.subtle.sign("HMAC", challengeKey, concatBytes(challengeDomain, raw));
  return `${base64(raw, true)}.${base64(new Uint8Array(signature), true)}`;
}

/** 核对挑战签名、作用域及期限，并返回 App Attest 需要的原始 JSON 摘要。 */
export async function verifyChallenge(token, key, action, origin, connection, now) {
  if (typeof token !== "string" || token.length > 4096) throw new Error("invalid challenge");
  const parts = token.split(".");
  if (parts.length !== 2) throw new Error("invalid challenge");
  const raw = fromBase64(parts[0], true);
  const signature = fromBase64(parts[1], true, 32);
  if (!(await crypto.subtle.verify("HMAC", key, signature, concatBytes(challengeDomain, raw)))) {
    throw new Error("invalid challenge signature");
  }
  const claims = JSON.parse(decoder.decode(raw));
  if (claims.v !== 1 || claims.action !== action || claims.origin !== origin || claims.connection !== connection ||
      claims.issuedAt > now || claims.expiresAt <= now) throw new Error("invalid challenge scope");
  return { claims, digest: await sha256(raw) };
}

/** 创建 v1 单条二进制下载响应，临时文件密钥仅封装给本次的客户端公钥。 */
export async function sealFile(plaintext, digest, recipient, keys) {
  const receiver = await suite.kem.deserializePublicKey(fromBase64(recipient, true, 32));
  const fileKey = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const [sender, cipherKey] = await Promise.all([
    suite.createSenderContext({ recipientPublicKey: receiver, senderKey: keys.sender, info: hpkeInfo }),
    crypto.subtle.importKey("raw", fileKey, "AES-GCM", false, ["encrypt"]),
  ]);
  const wrapped = await sender.seal(fileKey, digest);
  fileKey.fill(0);
  const header = encoder.encode(JSON.stringify({
    v: 1, serverKeyId: keys.serverKeyId, enc: base64(new Uint8Array(sender.enc), true),
    wrappedKey: base64(new Uint8Array(wrapped), true), nonce: base64(nonce, true),
  }));
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, header.length);
  const encrypted = await crypto.subtle.encrypt({
    name: "AES-GCM", iv: nonce, additionalData: concatBytes(fileDomain, digest),
  }, cipherKey, plaintext);
  return concatBytes(length, header, new Uint8Array(encrypted));
}
