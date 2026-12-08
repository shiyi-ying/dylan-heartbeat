// wecom_crypto.js — 企业微信消息加解密
const crypto = require("crypto");

class WXBizMsgCrypt {
  constructor(token, encodingAESKey, corpId) {
    this.token = token;
    this.corpId = corpId;
    this.aesKey = Buffer.from(encodingAESKey + "=", "base64");
    this.iv = this.aesKey.subarray(0, 16);
  }

  decrypt(encrypted) {
    const decipher = crypto.createDecipheriv("aes-256-cbc", this.aesKey, this.iv);
    decipher.setAutoPadding(false);
    const buf = Buffer.concat([decipher.update(encrypted, "base64"), decipher.final()]);
    // 去 PKCS#7 padding
    const pad = buf[buf.length - 1];
    const content = buf.subarray(0, buf.length - pad);
    // 16 字节随机串 + 4 字节消息长度(big-endian) + 明文 + corpId
    const msgLen = content.readUInt32BE(16);
    const msg = content.subarray(20, 20 + msgLen).toString("utf8");
    const extractedCorpId = content.subarray(20 + msgLen).toString("utf8");
    if (extractedCorpId !== this.corpId) throw new Error("CorpID 校验失败");
    return msg;
  }

  encrypt(text) {
    const random = crypto.randomBytes(16);
    const msgBuf = Buffer.from(text, "utf8");
    const corpBuf = Buffer.from(this.corpId, "utf8");
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(msgBuf.length, 0);
    const raw = Buffer.concat([random, lenBuf, msgBuf, corpBuf]);
    // PKCS#7 padding
    const blockSize = 32;
    const padLen = blockSize - (raw.length % blockSize);
    const padBuf = Buffer.alloc(padLen, padLen);
    const padded = Buffer.concat([raw, padBuf]);
    const cipher = crypto.createCipheriv("aes-256-cbc", this.aesKey, this.iv);
    cipher.setAutoPadding(false);
    return Buffer.concat([cipher.update(padded), cipher.final()]).toString("base64");
  }

  getSignature(timestamp, nonce, encrypted) {
    const arr = [this.token, timestamp, nonce, encrypted].sort();
    return crypto.createHash("sha1").update(arr.join("")).digest("hex");
  }
}

module.exports = WXBizMsgCrypt;
