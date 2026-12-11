import { decode, decodeFirst, Tokenizer, Type } from "cborg";
import { p256 } from "@noble/curves/nist.js";
import { Certificate, CertificateChainValidationEngine, CryptoEngine } from "pkijs";
import { concatBytes, fromBase64, sha256 } from "./crypto.mjs";

const appID = "ASX2695DJ4.com.ruikq.decar";
const appIDBytes = new TextEncoder().encode(appID);
const productionAAGUID = new Uint8Array([97, 112, 112, 97, 116, 116, 101, 115, 116, 0, 0, 0, 0, 0, 0, 0]);
const nonceOID = "1.2.840.113635.100.8.2";
const cborOptions = { allowIndefinite: false, allowBigInt: false, useMaps: true, rejectDuplicateMapKeys: true };
let rootCertificate;

/** 校验 App Attest 输入并提供适合测试日志的固定阶段名称。 */
function requireValid(condition, stage) {
  if (!condition) throw new Error(stage);
}

/** 比较已公开的摘要、应用标识或公钥字节。 */
function sameBytes(left, right) {
  return left instanceof Uint8Array && left.length === right.length && left.every((byte, i) => byte === right[i]);
}

/** 在解码前限定 CBOR 的深度和容器大小，沿用 Go 验证器的限额。 */
function checkCBOR(scanner, depth = 0) {
  requireValid(depth < 8 && !scanner.done(), "cbor_structure");
  const token = scanner.next();
  if (token.type === Type.map || token.type === Type.array) {
    requireValid(token.value <= 32, "cbor_structure");
    const children = token.value * (token.type === Type.map ? 2 : 1);
    for (let i = 0; i < children; i++) checkCBOR(scanner, depth + 1);
  } else {
    requireValid(token.type.terminal && token.type !== Type.break, "cbor_structure");
  }
}

/** 解码完整 CBOR map，或读取 COSE 公钥后保留剩余扩展字节。 */
function parseMap(bytes, first = false) {
  const scanner = new Tokenizer(bytes, cborOptions);
  checkCBOR(scanner);
  if (first) {
    const [map, remainder] = decodeFirst(bytes, cborOptions);
    requireValid(map instanceof Map, "cbor_map");
    return [map, remainder];
  }
  requireValid(scanner.done(), "cbor_trailing_data");
  const map = decode(bytes, cborOptions);
  requireValid(map instanceof Map, "cbor_map");
  return map;
}

/** 核对已分发应用的生产类别和签名覆盖的构建号。 */
function checkExtensions(bytes, expectedBuild) {
  const extensions = parseMap(bytes);
  if (extensions.has("apple_validation_category_01")) {
    const value = extensions.get("apple_validation_category_01");
    const category = value instanceof Uint8Array && value.length === 4
      ? new DataView(value.buffer, value.byteOffset, value.byteLength).getUint32(0, true) : value;
    requireValid(category === 2 || category === 4, "validation_category_not_allowed");
  }
  if (extensions.has("apple_bundle_version_01")) {
    requireValid(extensions.get("apple_bundle_version_01") === expectedBuild, "bundle_version_mismatch");
  }
}

/** 解析认证头。注册时还要提取凭证 ID 与 COSE P-256 公钥。 */
async function parseAuthenticator(bytes, expectedBuild, attestation) {
  requireValid(bytes instanceof Uint8Array && bytes.length >= 37, "authenticator_data");
  requireValid(sameBytes(bytes.subarray(0, 32), await sha256(appIDBytes)), "app_id_not_allowed");
  const flags = bytes[32];
  const counter = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(33);
  const auth = { counter };
  let extensions = bytes.subarray(37);
  if (attestation) {
    requireValid(extensions.length >= 50 && extensions[16] === 0 && extensions[17] === 32, "credential_data_length");
    requireValid(sameBytes(extensions.subarray(0, 16), productionAAGUID), "aaguid_environment_mismatch");
    auth.credentialID = extensions.subarray(18, 50);
    const [cose, remainder] = parseMap(extensions.subarray(50), true);
    const x = cose.get(-2);
    const y = cose.get(-3);
    requireValid(cose.get(1) === 2 && cose.get(3) === -7 && cose.get(-1) === 1 &&
      x instanceof Uint8Array && x.length === 32 && y instanceof Uint8Array && y.length === 32, "credential_public_key_format");
    auth.publicKey = concatBytes(new Uint8Array([4]), x, y);
    extensions = remainder;
  } else {
    // Apple TV 的固定长度断言只带 37 字节认证头，标志为 0x40。
    requireValid((flags & 0xc0) !== 0x40 || (flags === 0x40 && bytes.length === 37), "assertion_flags");
  }
  if (extensions.length || (flags & 0x80)) checkExtensions(extensions, expectedBuild);
  return auth;
}

/** 按 Apple App Attest 根证书验证链，并返回申请登记的叶证书。 */
async function verifyChain(x5c) {
  requireValid(Array.isArray(x5c) && x5c.length >= 2 && x5c.length <= 4 &&
    x5c.every((bytes) => bytes instanceof Uint8Array && bytes.length > 0 && bytes.length <= 16384), "certificate_chain");
  rootCertificate ??= Certificate.fromBER(fromBase64(__LOON_APP_ATTEST_ROOT__.replace(/-----[^-]+-----|\s+/g, "")));
  const [leaf, ...issuers] = x5c.map((bytes) => Certificate.fromBER(bytes));
  requireValid(!leaf.extensions?.find((extension) => extension.extnID === "2.5.29.19")?.parsedValue?.cA, "certificate_chain");
  const chain = new CertificateChainValidationEngine({ certs: [...issuers, leaf], trustedCerts: [rootCertificate] });
  const result = await chain.verify({}, new CryptoEngine({ name: "Pages Web Crypto", crypto }));
  const path = result.certificatePath;
  requireValid(result.result && path?.length >= 2 && sameBytes(path[0].tbsView, leaf.tbsView) &&
    sameBytes(path.at(-1).tbsView, rootCertificate.tbsView), "certificate_chain");
  return leaf;
}

/** 验证注册证明，并返回绑定到合法 Loon 签名的设备公钥。 */
export async function verifyAttestation(proof, keyID, digest, build) {
  const content = parseMap(proof);
  const statement = content.get("attStmt");
  requireValid(content.get("fmt") === "apple-appattest" && statement instanceof Map &&
    statement.get("receipt") instanceof Uint8Array && statement.get("receipt").length > 0, "attestation_format_or_receipt");
  const authData = content.get("authData");
  const auth = await parseAuthenticator(authData, build, true);
  requireValid(auth.counter === 0 && sameBytes(auth.credentialID, keyID), "registration_credential_id");
  const leaf = await verifyChain(statement.get("x5c"));
  const nonce = await sha256(concatBytes(authData, digest));
  const nonceExtensions = leaf.extensions?.filter((extension) => extension.extnID === nonceOID) ?? [];
  // DER 中的 SEQUENCE 包含显式标签 1，其中的 OCTET STRING 长度固定为 32 字节。
  const encodedNonce = concatBytes(new Uint8Array([0x30, 0x24, 0xa1, 0x22, 0x04, 0x20]), nonce);
  requireValid(nonceExtensions.length === 1 && sameBytes(nonceExtensions[0].extnValue.valueBlock.valueHexView, encodedNonce), "certificate_nonce_mismatch");
  const info = leaf.subjectPublicKeyInfo;
  const publicKey = info.subjectPublicKey.valueBlock.valueHexView;
  requireValid(info.algorithm.algorithmId === "1.2.840.10045.2.1" &&
    info.algorithm.algorithmParams?.valueBlock?.toString() === "1.2.840.10045.3.1.7" &&
    info.subjectPublicKey.valueBlock.unusedBits === 0 && sameBytes(publicKey, auth.publicKey) &&
    sameBytes(await sha256(publicKey), keyID), "credential_public_key_mismatch");
  await crypto.subtle.importKey("raw", publicKey, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return { appID, publicKey };
}

/** 验证已登记设备对本次挑战的断言签名，并返回签名覆盖的计数器。 */
export async function verifyAssertion(proof, key, digest, build) {
  const content = parseMap(proof);
  const authData = content.get("authenticatorData");
  const signature = content.get("signature");
  requireValid(key.app_id === appID && signature instanceof Uint8Array && signature.length >= 8 && signature.length <= 72,
    "assertion_signature_format");
  const auth = await parseAuthenticator(authData, build, false);
  const nonce = await sha256(concatBytes(authData, digest));
  const options = { format: "der", prehash: false, lowS: false };
  const publicKey = new Uint8Array(key.public_key);
  requireValid(p256.verify(signature, await sha256(nonce), publicKey, options) ||
    p256.verify(signature, nonce, publicKey, options), "assertion_signature");
  return auth.counter;
}
