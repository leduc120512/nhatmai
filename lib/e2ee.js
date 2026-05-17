const crypto = require("crypto");

const KEY_BUNDLE_VERSION = 1;
const MESSAGE_ENVELOPE_VERSION = 1;
const MESSAGE_SCHEME = "x25519-hkdf-sha256-aes-256-gcm+ed25519";

function sha256Hex(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function isBase64String(value, { minBytes = 1, maxBytes = 2048 } = {}) {
  if (typeof value !== "string" || !value.trim()) {
    return false;
  }

  try {
    const bytes = Buffer.from(value, "base64");

    if (!bytes.length) {
      return false;
    }

    return bytes.length >= minBytes && bytes.length <= maxBytes;
  } catch (error) {
    return false;
  }
}

function buildKeyBundlePayload({ username, signingPublicKey, encryptionPublicKey, version }) {
  return [
    "matcha-chat:key-bundle:v1",
    String(version),
    String(username || "").trim().toLowerCase(),
    String(signingPublicKey || "").trim(),
    String(encryptionPublicKey || "").trim()
  ].join("\n");
}

function normalizeKeyBundle(username, value) {
  if (!value || typeof value !== "object") {
    return null;
  }

  const version = Number(value.version || KEY_BUNDLE_VERSION);
  const signingPublicKey = String(value.signingPublicKey || "").trim();
  const encryptionPublicKey = String(value.encryptionPublicKey || "").trim();
  const keyBundleSignature = String(value.signature || value.keyBundleSignature || "").trim();

  if (version !== KEY_BUNDLE_VERSION) {
    return null;
  }

  if (!isBase64String(signingPublicKey, { minBytes: 32, maxBytes: 64 })) {
    return null;
  }

  if (!isBase64String(encryptionPublicKey, { minBytes: 32, maxBytes: 64 })) {
    return null;
  }

  if (!isBase64String(keyBundleSignature, { minBytes: 64, maxBytes: 128 })) {
    return null;
  }

  const keyFingerprint = sha256Hex(
    buildKeyBundlePayload({
      username,
      signingPublicKey,
      encryptionPublicKey,
      version
    })
  );

  return {
    keyVersion: version,
    signingPublicKey,
    encryptionPublicKey,
    keyBundleSignature,
    keyFingerprint
  };
}

function buildPublicKeyBundle(user) {
  if (!user?.signingPublicKey || !user?.encryptionPublicKey || !user?.keyBundleSignature) {
    return null;
  }

  return {
    version: Number(user.keyVersion || KEY_BUNDLE_VERSION),
    signingPublicKey: user.signingPublicKey,
    encryptionPublicKey: user.encryptionPublicKey,
    signature: user.keyBundleSignature,
    fingerprint: user.keyFingerprint || ""
  };
}

function parseEncryptedEnvelope(rawValue) {
  if (typeof rawValue !== "string" || !rawValue.trim()) {
    return null;
  }

  let payload;

  try {
    payload = JSON.parse(rawValue);
  } catch (error) {
    return null;
  }

  if (!payload || typeof payload !== "object") {
    return null;
  }

  const version = Number(payload.version || 0);
  const scheme = String(payload.scheme || "").trim();
  const senderId = String(payload.senderId || "").trim();
  const recipientId = String(payload.recipientId || "").trim();
  const senderFingerprint = String(payload.senderFingerprint || "").trim();
  const recipientFingerprint = String(payload.recipientFingerprint || "").trim();
  const senderEphemeralPublicKey = String(payload.senderEphemeralPublicKey || "").trim();
  const salt = String(payload.salt || "").trim();
  const nonce = String(payload.nonce || "").trim();
  const recipientWrapNonce = String(payload.recipientWrapNonce || "").trim();
  const recipientWrappedKey = String(payload.recipientWrappedKey || "").trim();
  const senderWrapNonce = String(payload.senderWrapNonce || "").trim();
  const senderWrappedKey = String(payload.senderWrappedKey || "").trim();
  const ciphertext = String(payload.ciphertext || "").trim();
  const sentAt = String(payload.sentAt || "").trim();
  const signature = String(payload.signature || "").trim();

  if (version !== MESSAGE_ENVELOPE_VERSION || scheme !== MESSAGE_SCHEME) {
    return null;
  }

  if (!senderId || !recipientId || !sentAt) {
    return null;
  }

  if (!/^[a-f0-9]{64}$/i.test(senderFingerprint) || !/^[a-f0-9]{64}$/i.test(recipientFingerprint)) {
    return null;
  }

  if (!isBase64String(senderEphemeralPublicKey, { minBytes: 32, maxBytes: 64 })) {
    return null;
  }

  if (!isBase64String(salt, { minBytes: 32, maxBytes: 64 })) {
    return null;
  }

  if (!isBase64String(nonce, { minBytes: 12, maxBytes: 32 })) {
    return null;
  }

  if (!isBase64String(recipientWrapNonce, { minBytes: 12, maxBytes: 32 })) {
    return null;
  }

  if (!isBase64String(recipientWrappedKey, { minBytes: 32, maxBytes: 256 })) {
    return null;
  }

  if (!isBase64String(senderWrapNonce, { minBytes: 12, maxBytes: 32 })) {
    return null;
  }

  if (!isBase64String(senderWrappedKey, { minBytes: 32, maxBytes: 256 })) {
    return null;
  }

  if (!isBase64String(ciphertext, { minBytes: 16, maxBytes: 1024 * 1024 })) {
    return null;
  }

  if (!isBase64String(signature, { minBytes: 64, maxBytes: 128 })) {
    return null;
  }

  return {
    version,
    scheme,
    senderId,
    recipientId,
    senderFingerprint: senderFingerprint.toLowerCase(),
    recipientFingerprint: recipientFingerprint.toLowerCase(),
    senderEphemeralPublicKey,
    salt,
    nonce,
    recipientWrapNonce,
    recipientWrappedKey,
    senderWrapNonce,
    senderWrappedKey,
    ciphertext,
    sentAt,
    signature
  };
}

function buildEnvelopeMetadata(envelope) {
  if (!envelope) {
    return null;
  }

  return {
    version: envelope.version,
    algorithm: envelope.scheme,
    iv: envelope.nonce,
    senderKey: envelope.senderFingerprint,
    recipientKey: envelope.recipientFingerprint
  };
}

module.exports = {
  KEY_BUNDLE_VERSION,
  MESSAGE_ENVELOPE_VERSION,
  MESSAGE_SCHEME,
  buildEnvelopeMetadata,
  buildKeyBundlePayload,
  buildPublicKeyBundle,
  normalizeKeyBundle,
  parseEncryptedEnvelope,
  sha256Hex
};
