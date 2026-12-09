// wecom.js — 企业微信自建应用回调服务
const Fastify = require("fastify");
const WXBizMsgCrypt = require("./wecom_crypto");

const TOKEN = String(process.env.WECOM_TOKEN || "").trim();
const AES_KEY = String(process.env.WECOM_ENCODING_AES_KEY || "").trim();
const CORP_ID = String(process.env.WECOM_CORP_ID || "").trim().toLowerCase();
const CORP_SECRET = String(process.env.WECOM_CORP_SECRET || "").trim();
const AGENT_ID = String(process.env.WECOM_AGENT_ID || "").trim();
const GATEWAY_BASE_URL = process.env.GATEWAY_BASE_URL;
const GATEWAY_API_KEY = process.env.GATEWAY_API_KEY;
const MODEL_NAME = process.env.MODEL_NAME || "gemini-2.5-flash";
const WECOM_PORT = process.env.WECOM_PORT || "4000";

if (!TOKEN || !AES_KEY || !CORP_ID || !CORP_SECRET || !AGENT_ID) {
  console.error("缺少企微环境变量");
  process.exit(1);
}

const crypt = new WXBizMsgCrypt(TOKEN, AES_KEY, CORP_ID);
const app = Fastify({ logger: false });
app.addContentTypeParser("text/xml", { parseAs: "string" }, (req, body, done) => done(null, body));
app.addContentTypeParser("application/xml", { parseAs: "string" }, (req, body, done) => done(null, body));
let tokenCache = { token: "", expiresAt: 0 };

async function getAccessToken() {
  if (tokenCache.token && Date.now() < tokenCache.expiresAt) return tokenCache.token;
  const url = `https://qyapi.weixin.qq.com/cgi-bin/gettoken?corpid=${CORP_ID}&corpsecret=${CORP_SECRET}`;
  const res = await fetch(url);
  const data = await res.json();
  if (data.errcode) throw new Error(`获取 access_token 失败: ${data.errmsg}`);
  tokenCache = { token: data.access_token, expiresAt: Date.now() + (data.expires_in - 300) * 1000 };
  return tokenCache.token;
}

async function sendText(userId, text) {
  const token = await getAccessToken();
  const res = await fetch(`https://qyapi.weixin.qq.com/cgi-bin/message/send?access_token=${token}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      touser: userId,
      msgtype: "text",
      agentid: Number(AGENT_ID),
      text: { content: text },
    }),
  });
  const data = await res.json();
  if (data.errcode) console.error("发送失败:", data);
  return data;
}

async function chatWithModel(userMsg) {
  const res = await fetch(`${GATEWAY_BASE_URL}/chat/completions`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${GATEWAY_API_KEY}` },
    body: JSON.stringify({ model: MODEL_NAME, messages: [{ role: "user", content: userMsg }] }),
  });
  const data = await res.json();if (!data.choices) console.error("模型返回:", JSON.stringify(data));
  return data.choices?.[0]?.message?.content || "（没收到回复）";
}

function parseXml(xml, tag) {
  const m = xml.match(new RegExp(`<${tag}><!\\[CDATA\\[([\\s\\S]*?)\\]\\]><\\/${tag}>`))
    || xml.match(new RegExp(`<${tag}>([^<]*)<\\/${tag}>`));
  return m ? m[1] : "";
}

app.get("/wecom", async (req, reply) => {
  const { msg_signature, timestamp, nonce, echostr } = req.query;
  try {
    const sig = crypt.getSignature(timestamp, nonce, echostr);
    if (sig !== msg_signature) { console.error("GET 签名不匹配"); return reply.code(403).send("签名不匹配"); }
    return reply.send(crypt.decrypt(echostr));
  } catch (e) {
    console.error("验证失败:", e.message);
    return reply.code(500).send("error");
  }
});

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
    if (sig !== msg_signature) { console.error("POST 签名不匹配"); return; }
    const xml = crypt.decrypt(encrypted);
    if (parseXml(xml, "MsgType") !== "text") return;
    const content = parseXml(xml, "Content");
    const fromUser = parseXml(xml, "FromUserName");
    if (!content) return;
    console.log(`[企微] ${fromUser}: ${content}`);
    const aiReply = await chatWithModel(content);
    await sendText(fromUser, aiReply);
  } catch (e) {
    console.error("处理消息出错:", e);
  }
});

app.get("/healthz", (_, reply) => reply.send("ok"));

app.listen({ port: Number(WECOM_PORT), host: "0.0.0.0" }, (err, addr) => {
  if (err) { console.error(err); process.exit(1); }
  console.log(`企微回调服务启动: ${addr}`);
});
