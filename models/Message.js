const mongoose = require("mongoose");

const AttachmentSchema = new mongoose.Schema({
  id: {
    type: String,
    required: true
  },
  url: {
    type: String,
    required: true
  },
  ciphertextSize: {
    type: Number,
    default: 0
  },
  sha256: {
    type: String,
    default: ""
  }
}, {
  _id: false
});

const EncryptionSchema = new mongoose.Schema({
  version: {
    type: Number,
    default: null
  },
  algorithm: {
    type: String,
    default: ""
  },
  iv: {
    type: String,
    default: ""
  },
  senderKey: {
    type: String,
    default: ""
  },
  recipientKey: {
    type: String,
    default: ""
  }
}, {
  _id: false
});

const MessageSchema = new mongoose.Schema({
  sender: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true,
    index: true
  },
  recipient: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true,
    index: true
  },
  content: {
    type: String,
    trim: true,
    maxlength: 2000,
    default: ""
  },
  ciphertext: {
    type: String,
    default: ""
  },
  encryption: {
    type: EncryptionSchema,
    default: null
  },
  attachments: {
    type: [AttachmentSchema],
    default: []
  }
}, {
  timestamps: true,
  versionKey: false
});

MessageSchema.index({ sender: 1, recipient: 1, createdAt: 1 });

module.exports = mongoose.model("Message", MessageSchema);
