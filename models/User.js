const mongoose = require("mongoose");

const UserSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    trim: true,
    minlength: 3,
    maxlength: 24
  },
  usernameLower: {
    type: String,
    trim: true,
    lowercase: true
  },
  passwordHash: {
    type: String,
    select: false
  },
  signingPublicKey: {
    type: String,
    default: ""
  },
  encryptionPublicKey: {
    type: String,
    default: ""
  },
  keyBundleSignature: {
    type: String,
    default: ""
  },
  keyFingerprint: {
    type: String,
    default: ""
  },
  keyVersion: {
    type: Number,
    default: 1
  },
  online: {
    type: Boolean,
    default: false,
    index: true
  },
  lastSeen: {
    type: Date,
    default: Date.now
  }
}, {
  timestamps: true,
  versionKey: false
});

UserSchema.index(
  { usernameLower: 1 },
  {
    unique: true,
    partialFilterExpression: {
      usernameLower: { $type: "string" }
    }
  }
);

module.exports = mongoose.model("User", UserSchema);
