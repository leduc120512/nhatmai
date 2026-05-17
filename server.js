require("dotenv").config({ quiet: true });

const crypto = require("crypto");
const express = require("express");
const http = require("http");
const path = require("path");
const fs = require("fs");

const bcrypt = require("bcryptjs");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const mongoose = require("mongoose");
const multer = require("multer");
const { Server } = require("socket.io");

const User = require("./models/User");
const Message = require("./models/Message");
const {
  KEY_BUNDLE_VERSION,
  buildEnvelopeMetadata,
  buildPublicKeyBundle,
  normalizeKeyBundle,
  parseEncryptedEnvelope
} = require("./lib/e2ee");

const DEFAULT_PORT = 5000;
const PORT = Number(process.env.PORT || DEFAULT_PORT);
const DEFAULT_SERVER_ORIGIN = `http://localhost:${PORT}`;
const MONGO_URI = process.env.MONGO_URI || "mongodb://127.0.0.1:27017/E2E_chat";
const JWT_SECRET = process.env.JWT_SECRET;
const SERVER_ORIGIN = String(process.env.SERVER_ORIGIN || DEFAULT_SERVER_ORIGIN).replace(/\/+$/, "");
const CLIENT_ORIGIN = String(process.env.CLIENT_ORIGIN || "http://localhost:3000").replace(/\/+$/, "");
const MAX_ATTACHMENT_SIZE = 10 * 1024 * 1024;
const MAX_ATTACHMENTS = 5;
const MAX_MESSAGE_ENVELOPE_SIZE = 256 * 1024;
const USERNAME_PATTERN = /^[A-Za-z0-9_.-]{3,24}$/;
const UPLOAD_ID_PATTERN = /^[A-Za-z0-9_.-]{8,120}$/;

const uploadDir = path.join(__dirname, "uploads");
const clientBuildDir = path.resolve(__dirname, "../client/build");
const allowedOrigins = new Set([
  CLIENT_ORIGIN,
  SERVER_ORIGIN,
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  `http://localhost:${PORT}`,
  `http://127.0.0.1:${PORT}`
]);

if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin(origin, callback) {
      if (!origin || allowedOrigins.has(origin)) {
        callback(null, true);
        return;
      }

      callback(new Error("Origin not allowed"));
    },
    credentials: true
  }
});

const activeConnections = new Map();
const authRouter = express.Router();

app.disable("x-powered-by");
app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.has(origin)) {
      callback(null, true);
      return;
    }

    callback(new Error("Origin not allowed"));
  },
  credentials: true
}));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));

server.on("error", (error) => {
  if (error.code === "EADDRINUSE") {
    console.error(`Port ${PORT} is already in use. Stop the conflicting process and retry.`);
    process.exit(1);
  }

  console.error("HTTP server error", error);
  process.exit(1);
});

const storage = multer.diskStorage({
  destination: (_req, _file, callback) => {
    callback(null, uploadDir);
  },
  filename: (_req, file, callback) => {
    const extension = path.extname(file.originalname).toLowerCase().slice(0, 10);
    const uniqueSuffix = `${Date.now()}-${crypto.randomBytes(6).toString("hex")}`;
    callback(null, `${uniqueSuffix}${extension}`);
  }
});

const upload = multer({
  storage,
  limits: {
    fileSize: MAX_ATTACHMENT_SIZE
  }
});

function asyncHandler(handler) {
  return (req, res, next) => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function normalizeUsername(value) {
  const username = String(value || "").trim();
  return USERNAME_PATTERN.test(username) ? username : null;
}

function isValidPassword(value) {
  return typeof value === "string" && value.length >= 8 && value.length <= 72;
}

function getUserRoom(userId) {
  return `user:${userId}`;
}

function getBearerToken(req) {
  const authorization = req.headers.authorization || "";

  if (!authorization.startsWith("Bearer ")) {
    return null;
  }

  return authorization.slice("Bearer ".length);
}

function normalizeUploadReference(value) {
  if (!value || typeof value !== "object") {
    return null;
  }

  const id = String(value.id || "").trim();
  const url = String(value.url || "").trim();
  const ciphertextSize = Number(value.ciphertextSize || 0);
  const sha256 = String(value.sha256 || "").trim().toLowerCase();

  if (!UPLOAD_ID_PATTERN.test(id)) {
    return null;
  }

  if (!url.startsWith("/api/uploads/")) {
    return null;
  }

  if (!Number.isFinite(ciphertextSize) || ciphertextSize < 0) {
    return null;
  }

  if (sha256 && !/^[a-f0-9]{64}$/i.test(sha256)) {
    return null;
  }

  return {
    id,
    url,
    ciphertextSize,
    sha256
  };
}

function buildUploadReference(file) {
  return {
    id: file.filename,
    url: `/api/uploads/${file.filename}`,
    ciphertextSize: file.size
  };
}

function signToken(user) {
  return jwt.sign(
    {
      sub: user._id.toString(),
      username: user.username
    },
    JWT_SECRET,
    {
      algorithm: "HS256",
      expiresIn: "7d"
    }
  );
}

function serializeUser(user) {
  return {
    id: user._id.toString(),
    username: user.username,
    keyBundle: buildPublicKeyBundle(user),
    online: Boolean(user.online),
    lastSeen: user.lastSeen || null
  };
}

function serializeMessage(message) {
  return {
    id: message._id.toString(),
    sender: serializeUser(message.sender),
    recipient: serializeUser(message.recipient),
    content: message.ciphertext || message.content || "",
    attachments: (message.attachments || []).map((attachment) => ({
      id: attachment.id,
      url: attachment.url,
      ciphertextSize: attachment.ciphertextSize,
      sha256: attachment.sha256 || ""
    })),
    createdAt: message.createdAt,
    updatedAt: message.updatedAt
  };
}

function findUserByUsername(username) {
  const usernameLower = username.toLowerCase();

  return User.findOne({
    $or: [
      { usernameLower },
      { username: new RegExp(`^${escapeRegex(username)}$`, "i") }
    ]
  });
}

function hasStoredKeyBundle(user) {
  return Boolean(
    user?.signingPublicKey &&
    user?.encryptionPublicKey &&
    user?.keyBundleSignature &&
    user?.keyFingerprint
  );
}

function keyBundlesMatch(user, keyBundle) {
  return (
    String(user.signingPublicKey || "") === keyBundle.signingPublicKey &&
    String(user.encryptionPublicKey || "") === keyBundle.encryptionPublicKey &&
    String(user.keyBundleSignature || "") === keyBundle.keyBundleSignature &&
    String(user.keyFingerprint || "") === keyBundle.keyFingerprint &&
    Number(user.keyVersion || KEY_BUNDLE_VERSION) === keyBundle.keyVersion
  );
}

function assignKeyBundle(user, keyBundle) {
  user.signingPublicKey = keyBundle.signingPublicKey;
  user.encryptionPublicKey = keyBundle.encryptionPublicKey;
  user.keyBundleSignature = keyBundle.keyBundleSignature;
  user.keyFingerprint = keyBundle.keyFingerprint;
  user.keyVersion = keyBundle.keyVersion;
}

async function broadcastPresenceForUserId(userId) {
  const user = await User.findById(userId);

  if (!user) {
    return;
  }

  io.emit("presence:update", {
    userId: user._id.toString(),
    online: Boolean(user.online),
    lastSeen: user.lastSeen || null
  });
}

const requireAuth = asyncHandler(async (req, res, next) => {
  const token = getBearerToken(req);

  if (!token) {
    res.status(401).json({ message: "Authentication is required." });
    return;
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET, {
      algorithms: ["HS256"]
    });
    const user = await User.findById(payload.sub);

    if (!user) {
      res.status(401).json({ message: "Invalid session." });
      return;
    }

    req.user = user;
    next();
  } catch (error) {
    res.status(401).json({ message: "Invalid session." });
  }
});

async function createAndBroadcastMessage({ sender, recipient, ciphertext, uploadRefs, envelope }) {
  const message = await Message.create({
    sender: sender._id,
    recipient: recipient._id,
    content: "",
    ciphertext,
    attachments: uploadRefs,
    encryption: buildEnvelopeMetadata(envelope)
  });

  const populatedMessage = await Message.findById(message._id)
    .populate(
      "sender",
      "username online lastSeen signingPublicKey encryptionPublicKey keyBundleSignature keyFingerprint keyVersion"
    )
    .populate(
      "recipient",
      "username online lastSeen signingPublicKey encryptionPublicKey keyBundleSignature keyFingerprint keyVersion"
    );

  const serialized = serializeMessage(populatedMessage);

  io.to(getUserRoom(sender._id.toString())).emit("message:new", serialized);
  io.to(getUserRoom(recipient._id.toString())).emit("message:new", serialized);

  return serialized;
}

async function cleanupLegacyIndexes() {
  try {
    const userCollection = mongoose.connection.collection("users");
    const indexes = await userCollection.indexes();
    const legacyUserIndex = indexes.find((index) => index.name === "userId_1");

    if (legacyUserIndex) {
      await userCollection.dropIndex("userId_1");
      console.log("Dropped legacy users.userId_1 index");
    }
  } catch (error) {
    if (error.codeName !== "NamespaceNotFound") {
      throw error;
    }
  }

  await User.syncIndexes();
  await Message.syncIndexes();
}

app.get("/api/health", (_req, res) => {
  res.json({ status: "ok" });
});

app.get("/api/test", (_req, res) => {
  res.json({ message: "Backend running" });
});

authRouter.post("/register", asyncHandler(async (req, res) => {
  const username = normalizeUsername(req.body.username);
  const password = String(req.body.password || "");
  const keyBundle = normalizeKeyBundle(username, req.body.keyBundle);

  if (!username) {
    res.status(400).json({
      message:
        "Username must be 3 to 24 characters and contain only letters, numbers, dots, dashes, or underscores."
    });
    return;
  }

  if (!isValidPassword(password)) {
    res.status(400).json({
      message: "Password must be between 8 and 72 characters."
    });
    return;
  }

  if (!keyBundle) {
    res.status(400).json({ message: "A valid signed key bundle is required." });
    return;
  }

  const existingUser = await findUserByUsername(username);

  if (existingUser) {
    res.status(409).json({ message: "That username is already in use." });
    return;
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const user = await User.create({
    username,
    usernameLower: username.toLowerCase(),
    passwordHash,
    ...keyBundle,
    online: false,
    lastSeen: new Date()
  });

  res.status(201).json({
    token: signToken(user),
    user: serializeUser(user)
  });
}));

authRouter.post("/login", asyncHandler(async (req, res) => {
  const username = normalizeUsername(req.body.username);
  const password = String(req.body.password || "");
  const keyBundle = normalizeKeyBundle(username, req.body.keyBundle);

  if (!username || !password) {
    res.status(400).json({ message: "Username and password are required." });
    return;
  }

  if (!keyBundle) {
    res.status(400).json({ message: "A valid signed key bundle is required." });
    return;
  }

  const user = await findUserByUsername(username).select("+passwordHash");

  if (!user) {
    res.status(401).json({ message: "Invalid username or password." });
    return;
  }

  let isPasswordValid = false;

  if (user.passwordHash) {
    isPasswordValid = await bcrypt.compare(password, user.passwordHash);
  }

  if (!isPasswordValid) {
    res.status(401).json({ message: "Invalid username or password." });
    return;
  }

  if (!user.usernameLower) {
    user.usernameLower = user.username.toLowerCase();
  }

  if (!hasStoredKeyBundle(user)) {
    assignKeyBundle(user, keyBundle);
  } else if (!keyBundlesMatch(user, keyBundle)) {
    res.status(409).json({
      message:
        "This account is already bound to a different device key bundle. Key rotation is not supported in this demo yet."
    });
    return;
  }

  await user.save();

  res.json({
    token: signToken(user),
    user: serializeUser(user)
  });
}));

authRouter.get("/me", requireAuth, asyncHandler(async (req, res) => {
  res.json({ user: serializeUser(req.user) });
}));

authRouter.post("/logout", requireAuth, (_req, res) => {
  res.json({ success: true });
});

app.use("/api/auth", authRouter);

app.get("/api/users", requireAuth, asyncHandler(async (req, res) => {
  const query = String(req.query.q || "").trim().toLowerCase();
  const filters = {
    _id: { $ne: req.user._id }
  };

  if (query) {
    filters.$or = [
      {
        usernameLower: {
          $regex: escapeRegex(query)
        }
      },
      {
        username: new RegExp(escapeRegex(query), "i")
      }
    ];
  }

  const users = await User.find(filters)
    .sort({ online: -1, username: 1 })
    .limit(query ? 50 : 200);

  res.json({
    users: users.map(serializeUser)
  });
}));

app.get("/api/users/:userId/keys", requireAuth, asyncHandler(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.userId)) {
    res.status(400).json({ message: "Invalid user id." });
    return;
  }

  const user = await User.findById(req.params.userId);

  if (!user) {
    res.status(404).json({ message: "User not found." });
    return;
  }

  const keyBundle = buildPublicKeyBundle(user);

  if (!keyBundle) {
    res.status(404).json({ message: "Key bundle not found." });
    return;
  }

  res.json({
    user: serializeUser(user),
    keyBundle
  });
}));

app.get("/api/conversations", requireAuth, asyncHandler(async (req, res) => {
  const messages = await Message.find({
    $or: [
      { sender: req.user._id },
      { recipient: req.user._id }
    ]
  })
    .sort({ createdAt: -1 })
    .limit(300)
    .populate(
      "sender",
      "username online lastSeen signingPublicKey encryptionPublicKey keyBundleSignature keyFingerprint keyVersion"
    )
    .populate(
      "recipient",
      "username online lastSeen signingPublicKey encryptionPublicKey keyBundleSignature keyFingerprint keyVersion"
    );

  const seen = new Set();
  const conversations = [];

  for (const message of messages) {
    if (!message.sender || !message.recipient) {
      continue;
    }

    const otherUser =
      message.sender._id.toString() === req.user._id.toString()
        ? message.recipient
        : message.sender;
    const otherUserId = otherUser._id.toString();

    if (seen.has(otherUserId)) {
      continue;
    }

    seen.add(otherUserId);
    conversations.push({
      user: serializeUser(otherUser),
      lastMessage: serializeMessage(message)
    });
  }

  res.json({ conversations });
}));

app.get("/api/messages/:userId", requireAuth, asyncHandler(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.userId)) {
    res.status(400).json({ message: "Invalid user id." });
    return;
  }

  const otherUser = await User.findById(req.params.userId);

  if (!otherUser) {
    res.status(404).json({ message: "User not found." });
    return;
  }

  const messages = await Message.find({
    $or: [
      { sender: req.user._id, recipient: otherUser._id },
      { sender: otherUser._id, recipient: req.user._id }
    ]
  })
    .sort({ createdAt: 1 })
    .limit(500)
    .populate(
      "sender",
      "username online lastSeen signingPublicKey encryptionPublicKey keyBundleSignature keyFingerprint keyVersion"
    )
    .populate(
      "recipient",
      "username online lastSeen signingPublicKey encryptionPublicKey keyBundleSignature keyFingerprint keyVersion"
    );

  res.json({
    messages: messages.map(serializeMessage)
  });
}));

app.post("/api/messages", requireAuth, asyncHandler(async (req, res) => {
  const recipientId = String(req.body.recipientId || "").trim();
  const ciphertext = typeof req.body.content === "string" ? req.body.content.trim() : "";
  const envelope = parseEncryptedEnvelope(ciphertext);
  const uploadRefs = Array.isArray(req.body.uploads)
    ? req.body.uploads
        .slice(0, MAX_ATTACHMENTS)
        .map(normalizeUploadReference)
        .filter(Boolean)
    : [];

  if (!mongoose.isValidObjectId(recipientId)) {
    res.status(400).json({ message: "Invalid recipient." });
    return;
  }

  if (recipientId === req.user._id.toString()) {
    res.status(400).json({ message: "You cannot message yourself." });
    return;
  }

  if (!envelope) {
    res.status(400).json({ message: "A valid encrypted message envelope is required." });
    return;
  }

  if (ciphertext.length > MAX_MESSAGE_ENVELOPE_SIZE) {
    res.status(400).json({
      message: `Encrypted payloads cannot exceed ${MAX_MESSAGE_ENVELOPE_SIZE} characters.`
    });
    return;
  }

  if (envelope.senderId !== req.user._id.toString() || envelope.recipientId !== recipientId) {
    res.status(400).json({ message: "Envelope identity mismatch." });
    return;
  }

  const recipient = await User.findById(recipientId);

  if (!recipient) {
    res.status(404).json({ message: "Recipient not found." });
    return;
  }

  if (!hasStoredKeyBundle(req.user) || !hasStoredKeyBundle(recipient)) {
    res.status(400).json({ message: "Both users must have registered key bundles." });
    return;
  }

  if (
    envelope.senderFingerprint !== req.user.keyFingerprint ||
    envelope.recipientFingerprint !== recipient.keyFingerprint
  ) {
    res.status(400).json({ message: "Envelope fingerprint mismatch." });
    return;
  }

  const message = await createAndBroadcastMessage({
    sender: req.user,
    recipient,
    ciphertext,
    uploadRefs,
    envelope
  });

  res.status(201).json({ message });
}));

app.post("/api/uploads", requireAuth, upload.single("file"), asyncHandler(async (req, res) => {
  if (!req.file) {
    res.status(400).json({ message: "A file is required." });
    return;
  }

  res.status(201).json({
    upload: buildUploadReference(req.file)
  });
}));

app.get("/api/uploads/:uploadId", requireAuth, asyncHandler(async (req, res) => {
  const uploadId = String(req.params.uploadId || "").trim();

  if (!UPLOAD_ID_PATTERN.test(uploadId)) {
    res.status(400).json({ message: "Invalid upload id." });
    return;
  }

  const filePath = path.resolve(uploadDir, uploadId);

  if (!filePath.startsWith(uploadDir)) {
    res.status(400).json({ message: "Invalid upload path." });
    return;
  }

  if (!fs.existsSync(filePath)) {
    res.status(404).json({ message: "Upload not found." });
    return;
  }

  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Cache-Control", "no-store");
  res.sendFile(filePath);
}));

io.use(async (socket, next) => {
  try {
    const token = socket.handshake.auth?.token;

    if (!token) {
      next(new Error("Unauthorized"));
      return;
    }

    const payload = jwt.verify(token, JWT_SECRET, {
      algorithms: ["HS256"]
    });
    const user = await User.findById(payload.sub);

    if (!user) {
      next(new Error("Unauthorized"));
      return;
    }

    socket.user = user;
    next();
  } catch (error) {
    next(new Error("Unauthorized"));
  }
});

io.on("connection", async (socket) => {
  const userId = socket.user._id.toString();
  const currentConnections = activeConnections.get(userId) || 0;

  activeConnections.set(userId, currentConnections + 1);
  socket.join(getUserRoom(userId));

  if (currentConnections === 0) {
    await User.findByIdAndUpdate(userId, {
      online: true,
      lastSeen: new Date()
    });
    await broadcastPresenceForUserId(userId);
  }

  socket.on("disconnect", async () => {
    const remainingConnections = Math.max((activeConnections.get(userId) || 1) - 1, 0);

    if (remainingConnections === 0) {
      activeConnections.delete(userId);
      await User.findByIdAndUpdate(userId, {
        online: false,
        lastSeen: new Date()
      });
      await broadcastPresenceForUserId(userId);
      return;
    }

    activeConnections.set(userId, remainingConnections);
  });
});

app.use("/api", (_req, res) => {
  res.status(404).json({ message: "Endpoint not found." });
});

if (fs.existsSync(clientBuildDir)) {
  app.use(express.static(clientBuildDir));
  app.get(/^(?!\/api).*/, (_req, res) => {
    res.sendFile(path.join(clientBuildDir, "index.html"));
  });
}

app.use((error, _req, res, _next) => {
  if (error instanceof multer.MulterError) {
    res.status(400).json({ message: error.message });
    return;
  }

  if (error.message === "Origin not allowed") {
    res.status(403).json({ message: "Origin not allowed." });
    return;
  }

  console.error(error);
  res.status(500).json({ message: "Internal server error." });
});

async function start() {
  try {
    if (!JWT_SECRET || JWT_SECRET === "replace-this-development-secret-before-production") {
      throw new Error("JWT_SECRET must be set in the environment before starting the server.");
    }

    await mongoose.connect(MONGO_URI);
    await cleanupLegacyIndexes();
    mongoose.connection.on("error", (error) => {
      console.error("MongoDB runtime error", error);
    });
    console.log(`MongoDB connected: ${MONGO_URI}`);
    server.listen(PORT, () => {
      console.log(`Server listening on ${SERVER_ORIGIN}`);
      console.log(`Auth base URL: ${SERVER_ORIGIN}/api/auth`);
      console.log(`Test endpoint: ${SERVER_ORIGIN}/api/test`);
    });
  } catch (error) {
    console.error("Failed to start server", error);
    process.exit(1);
  }
}

start();
