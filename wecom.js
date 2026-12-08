// wecom.js — 企业微信自建应用回调服务
const Fastify = require("fastify");
const crypto = require("crypto");
const WXBizMsgCrypt = require("./wecom_crypto");

// ---- 环境变量 ----
const {
  WECOM_TOKEN,
  WECOM_ENCODING_AES_KEY,
  WECOM_CORP_ID,
  WECOM_CORP_SECRET,
  WECOM_AGENT_ID,
  GATEWAY_BASE_URL,
  GATEWAY_API_KEY,
  MODEL_NAME = "gemini-2.5-flash",
  WECOM_PORT = "4000",
} = process.env;

if (!WECOM_TOKEN || !WECOM_ENCODING_AES_KEY || !WECOM_CORP_ID || !WECOM_CORP_SECRET || !WECOM_AGENT_ID) {
  console.error("缺少企微环境变量，检查 WECOM_TOKEN / WECOM_ENCODING_AES_KEY / WECOM_CORP_ID / WECOM_CORP_SECRET / WECOM_AGENT_ID");
  process.exit(1);
}

const crypt = new WXBizMsgCrypt(WECOM_TOKEN, WECOM_ENCODING_AES_KEY, WECOM_CORP_ID);
const app = Fastify({ logger: false });

// ---- access_token 缓存 ----
let tokenCache = { token: "", expiresAt: 0 };

async function getAccessToken() {
  if (tokenCache.token && Date.now() < tokenCache.expiresAt) return tokenCache.token;
  const url = `https://qyapi.weixin.qq.com/cgi-bin/gettoken?corpid=${WECOM_CORP_ID}&corpsecret=${WECOM_CORP_SECRET}`;
  const res = await fetch(url);
  const data = await res.json();
  if (data.errcode) throw new Error(`获取 access_token 失败: ${data.errmsg}`);
  tokenCache = { token: data.access_token, expiresAt: Date.now() + (data.expires_in - 300) * 1000 };
  return tokenCache.token;
}

// ---- 发消息给用户 ----
async function sendText(userId, text) {
  const token = await getAccessToken();
  const res = await fetch(`https://qyapi.weixin.qq.com/cgi-bin/message/send?access_token=${token}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      touser: userId,
      msgtype: "text",
      agentid: Number(WECOM_AGENT_ID),
      text: { content: text },
    }),
  });
  const data = await res.json();
  if (data.errcode) console.error("发送失败:", data);
  return data;
}

// ---- 调模型 ----
async function chatWithModel(userMsg) {
  const res = await fetch(`${GATEWAY_BASE_URL}/chat/completions`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${GATEWAY_API_KEY}`,
    },
    body: JSON.stringify({
      model: MODEL_NAME,
      messages: [{ role: "user", content: userMsg }],
    }),
  });
  const data = await res.json();
  return data.choices?.[0]?.message?.content || "（没收到回复）";
}

// ---- 解析 XML ----
function parseXml(xml, tag) {
  const m = xml.match(new RegExp(`<${tag}><!\\[CDATA\\[([\\s\\S]*?)\\]\\]><\\/${tag}>`))
    || xml.match(new RegExp(`<${tag}>([^<]*)<\\/${tag}>`));
  return m ? m[1] : "";
}

// ---- 回调验证 (GET) ----
app.get("/wecom", async (req, reply) => {
  const { msg_signature, timestamp, nonce, echostr } = req.query;
  try {
    const sig = crypt.getSignature(timestamp, nonce, echostr);
    if (sig !== msg_signature) return reply.code(403).send("签名不匹配");
    const echo = crypt.decrypt(echostr);
    return reply.send(echo);
  } catch (e) {
    console.error("验证失败:", e.message);
    return reply.code(500).send("error");
  }
});

// ---- 接收消息 (POST) ----
app.post("/wecom", async (req, reply) => {
  reply.send("success");

  try {
    const { msg_signature, timestamp, nonce } = req.query;
    const body = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
    const encryptMatch = body.match(/<Encrypt><!?\[?CDATA\[?([\s\S]*?)\]?\]?><\/Encrypt>/)
      || body.match(/<Encrypt>([\s\S]*?)<\/Encrypt>/);
    if (!encryptMatch) return;
    const encrypted = encryptMatch[1];
    const sig = crypt.getSignature(timestamp, nonce, encrypted);
    if (sig !== msg_signature) { console.error("消息签名不匹配"); return; }
    const xml = crypt.decrypt(encrypted);
    const msgType = parseXml(xml, "MsgType");
    if (msgType !== "text") return;
    const content = parseXml(xml, "Content");
    const fromUser = parseXml(xml, "FromUserName");
    if (!content) return;

    console.log(`[企微] ${fromUser}: ${content}`);
    const aiReply = await chatWithModel(content);
    console.log(`[回复] ${aiReply.slice(0, 80)}`);
    await sendText(fromUser, aiReply);
  } catch (e) {
    console.error("处理消息出错:", e);
  }
});

// ---- 健康检查 ----
app.get("/healthz", (_, reply) => reply.send("ok"));

// ---- 启动 ----
app.listen({ port: Number(WECOM_PORT), host: "0.0.0.0" }, (err, addr) => {
  if (err) { console.error(err); process.exit(1); }
  console.log(`企微回调服务启动: ${addr}`);
});
