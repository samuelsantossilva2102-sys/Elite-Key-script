
require("dotenv").config();

const express = require("express");
const { Pool } = require("pg");
const crypto = require("crypto");

const app = express();
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_DURATION = 8 * 60 * 60 * 1000;

function sign(value) {
  return crypto
    .createHmac("sha256", ADMIN_PASSWORD)
    .update(value)
    .digest("hex");
}

function isAdmin(req) {
  if (!ADMIN_PASSWORD) return false;

  const cookies = req.headers.cookie || "";
  const match = cookies.match(/elite_admin_session=([^;]+)/);

  if (!match) return false;

  const parts = decodeURIComponent(match[1]).split(".");
  if (parts.length !== 2) return false;

  const timestamp = Number(parts[0]);

  if (
    !Number.isFinite(timestamp) ||
    Date.now() - timestamp > SESSION_DURATION ||
    timestamp > Date.now()
  ) return false;

  const expected = sign(parts[0]);

  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expected);

  return a.length === b.length &&
    crypto.timingSafeEqual(a, b);
}

function requireAdmin(req, res, next) {
  if (!isAdmin(req)) {
    return res.status(401).json({
      error: "Acesso não autorizado."
    });
  }

  next();
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS keys (
      id SERIAL PRIMARY KEY,
      key_value TEXT UNIQUE NOT NULL,
      roblox_user_id TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      activated_at TIMESTAMPTZ,
      expires_at TIMESTAMPTZ,
      revoked BOOLEAN DEFAULT FALSE,
      delivered_at TIMESTAMPTZ
    )
  `);

  await pool.query("ALTER TABLE keys ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ");

  console.log("Banco de dados conectado e preparado!");
}

app.get("/", (req, res) => {
  res.send("ELITE KEY SYSTEM ONLINE");
});

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({
      status: "online",
      database: "connected"
    });
  } catch {
    res.status(503).json({
      status: "error",
      database: "disconnected"
    });
  }
});

// Login do administrador
app.post("/admin/login", (req, res) => {
  if (!ADMIN_PASSWORD) {
    return res.status(503).json({
      error: "Senha administrativa não configurada."
    });
  }

  const password = req.body.password || "";

  const a = Buffer.from(password);
  const b = Buffer.from(ADMIN_PASSWORD);

  const valid = a.length === b.length &&
    crypto.timingSafeEqual(a, b);

  if (!valid) {
    return res.status(401).json({
      error: "Senha incorreta."
    });
  }

  const timestamp = String(Date.now());
  const token = timestamp + "." + sign(timestamp);

  res.setHeader(
    "Set-Cookie",
    `elite_admin_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`
  );

  res.json({ success: true });
});

app.post("/admin/logout", (req, res) => {
  res.setHeader(
    "Set-Cookie",
    "elite_admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
  );

  res.json({ success: true });
});

// Painel administrativo
app.get("/admin", (req, res) => {
  res.type("html").send(`<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Elite Admin</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#090b12;color:#fff;font-family:Arial,sans-serif;padding:20px}
main{max-width:900px;margin:auto}
h1{color:#e5b94b}
.card{background:#151925;border:1px solid #30384b;border-radius:13px;padding:18px;margin:14px 0}
input,button{padding:13px;border-radius:8px;border:0;font-size:15px}
input{background:#252c3b;color:white;width:100%;margin:8px 0}
button{background:#d6a83d;color:#111;font-weight:bold;cursor:pointer;margin:4px}
button.danger{background:#c74343;color:white}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.stat{background:#20283a;padding:15px;border-radius:10px}
.stat strong{display:block;font-size:25px;color:#e5b94b;margin-top:8px}
.key{overflow-wrap:anywhere;border-bottom:1px solid #30384b;padding:13px 0}
small{color:#abb4c8}
.hidden{display:none}
</style>
</head>
<body>
<main>
<h1>👑 ELITE ADMIN</h1>
<p><small>Elite Key System — Painel administrativo</small></p>

<section id="login" class="card">
<h2>Login do administrador</h2>
<input id="password" type="password" placeholder="Senha administrativa">
<button onclick="login()">Entrar</button>
<p id="loginMsg"></p>
</section>

<section id="dashboard" class="hidden">
<div class="card">
<h2>Visão geral</h2>
<div class="stats">
<div class="stat">Total<strong id="total">0</strong></div>
<div class="stat">Ativadas<strong id="active">0</strong></div>
<div class="stat">Revogadas<strong id="revoked">0</strong></div>
</div>
</div>

<div class="card">
<h2>Gerar nova Key</h2>
<button onclick="generateKey()">+ GERAR KEY</button>
<p id="generated"></p>
</div>

<div class="card">
<h2>Keys cadastradas</h2>
<button onclick="loadKeys()">Atualizar lista</button>
<div id="keys"></div>
</div>

<button class="danger" onclick="logout()">Sair do painel</button>
</section>
</main>

<script>
async function api(url, options={}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      "Content-Type":"application/json",
      ...(options.headers || {})
    }
  });

  const data = await response.json();

  if (!response.ok) throw new Error(data.error || data.message || "Erro");

  return data;
}

async function login() {
  const msg = document.getElementById("loginMsg");

  try {
    await api("/admin/login", {
      method:"POST",
      body:JSON.stringify({
        password:document.getElementById("password").value
      })
    });

    showDashboard();
  } catch(e) {
    msg.textContent = e.message;
  }
}

function showDashboard() {
  document.getElementById("login").classList.add("hidden");
  document.getElementById("dashboard").classList.remove("hidden");
  loadKeys();
}

async function checkLogin() {
  try {
    await api("/admin/api/keys");
    showDashboard();
  } catch(e) {}
}

async function generateKey() {
  try {
    const data = await api("/admin/api/keys", {
      method:"POST",
      body:JSON.stringify({})
    });

    document.getElementById("generated").textContent =
      "Nova Key: " + data.key;

    loadKeys();
  } catch(e) {
    alert(e.message);
  }
}

async function loadKeys() {
  try {
    const data = await api("/admin/api/keys");

    document.getElementById("total").textContent = data.stats.total;
    document.getElementById("active").textContent = data.stats.active;
    document.getElementById("revoked").textContent = data.stats.revoked;

    const container = document.getElementById("keys");
    container.replaceChildren();

    data.keys.forEach(item => {
      const div = document.createElement("div");
      div.className = "key";

      const title = document.createElement("strong");
      title.textContent = item.key_value;

      const info = document.createElement("p");
      info.textContent =
        "ID: " + item.id +
        " | Roblox: " + (item.roblox_user_id || "Não ativada") +
        " | Status: " +
        (item.revoked ? "Revogada" :
        item.expires_at && new Date(item.expires_at) < new Date()
          ? "Expirada" :
        item.activated_at ? "Ativada" : "Disponível");

      div.append(title, info);

      if (!item.revoked) {
        const btn = document.createElement("button");
        btn.className = "danger";
        btn.textContent = "Revogar";
        btn.onclick = () => revokeKey(item.id);
        div.append(btn);
      }

      container.append(div);
    });
  } catch(e) {
    alert(e.message);
  }
}

async function revokeKey(id) {
  if (!confirm("Deseja realmente revogar esta Key?")) return;

  try {
    await api("/admin/api/keys/" + id + "/revoke", {
      method:"POST",
      body:JSON.stringify({})
    });

    loadKeys();
  } catch(e) {
    alert(e.message);
  }
}

async function logout() {
  await api("/admin/logout", {
    method:"POST",
    body:JSON.stringify({})
  });

  location.reload();
}

checkLogin();
</script>
</body>
</html>`);
});

// API administrativa: listar Keys e estatísticas
app.get("/admin/api/keys", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT id, key_value, roblox_user_id,
      created_at, activated_at, expires_at, revoked
      FROM keys
      ORDER BY id DESC
      LIMIT 200
    `);

    const stats = await pool.query(`
      SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (
          WHERE activated_at IS NOT NULL
          AND expires_at > NOW()
          AND revoked = FALSE
        )::int AS active,
        COUNT(*) FILTER (
          WHERE revoked = TRUE
        )::int AS revoked
      FROM keys
    `);

    res.json({
      keys: result.rows,
      stats: stats.rows[0]
    });
  } catch(error) {
    console.error(error);
    res.status(500).json({ error: "Erro ao consultar Keys." });
  }
});

// Gerar Key
app.post("/admin/api/keys", requireAdmin, async (req, res) => {
  try {
    const key = "ELITE-" +
      crypto.randomBytes(12).toString("hex").toUpperCase();

    await pool.query(
      "INSERT INTO keys (key_value) VALUES ($1)",
      [key]
    );

    res.json({ success: true, key });
  } catch(error) {
    console.error(error);
    res.status(500).json({ error: "Erro ao gerar Key." });
  }
});

// Revogar Key
app.post("/admin/api/keys/:id/revoke", requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).json({ error: "ID inválido." });
    }

    const result = await pool.query(
      "UPDATE keys SET revoked = TRUE WHERE id = $1",
      [id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "Key não encontrada." });
    }

    res.json({ success: true });
  } catch(error) {
    console.error(error);
    res.status(500).json({ error: "Erro ao revogar Key." });
  }
});


// Entrega de Key após confirmação do Linkvertise Anti-Bypassing
app.get("/getkey", async (req, res) => {
  const hash = String(req.query.hash || "").trim();
  const token = process.env.LINKVERTISE_ANTI_BYPASS_TOKEN;

  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");

  if (!token) {
    return res.status(503).send("ELITE KEY SYSTEM: Anti-Bypass não configurado.");
  }

  if (!/^[A-Za-z0-9]{64}$/.test(hash)) {
    return res.status(400).send("Acesso inválido. Conclua o Linkvertise para receber sua Key.");
  }

  try {
    const verifyUrl = new URL("https://publisher.linkvertise.com/api/v1/anti_bypassing");
    verifyUrl.searchParams.set("token", token);
    verifyUrl.searchParams.set("hash", hash);

    const response = await fetch(verifyUrl, {
      method: "POST",
      signal: AbortSignal.timeout(10000)
    });
    const confirmation = (await response.text()).trim();
    let confirmed = confirmation === "TRUE";

    // Algumas respostas da API chegam em JSON, por exemplo: {"status":true}.
    if (!confirmed) {
      try {
        const parsed = JSON.parse(confirmation);
        confirmed = parsed?.status === true;
      } catch {
        // Mantém a resposta original para diagnóstico abaixo.
      }
    }

    if (!response.ok || !confirmed) {
      // Diagnóstico sem expor o token nem o hash.
      console.error("Linkvertise recusou a confirmação:", {
        httpStatus: response.status,
        response: confirmation.slice(0, 120)
      });

      if (confirmation.includes("WRONG_TOKEN")) {
        return res.status(502).send("ERRO LINKVERTISE: o Anti-Bypass Token foi recusado. Confira o token salvo no Render.");
      }

      if (confirmation === "FALSE" || confirmation.includes('"status":false')) {
        return res.status(403).send("ERRO LINKVERTISE: hash não encontrado ou expirado. O link pode não ser um Target Link válido ou a confirmação chegou tarde.");
      }

      return res.status(502).send("ERRO LINKVERTISE: resposta não confirmada pela API (" + confirmation.slice(0, 80) + ").");
    }

    const client = await pool.connect();
    let key;

    try {
      await client.query("BEGIN");
      const selected = await client.query(`
        SELECT id FROM keys
        WHERE activated_at IS NULL
          AND delivered_at IS NULL
          AND revoked = FALSE
        ORDER BY id ASC
        LIMIT 1
        FOR UPDATE SKIP LOCKED
      `);

      if (!selected.rowCount) {
        await client.query("ROLLBACK");
        return res.status(503).send("No momento não há Keys disponíveis. Entre em contato com o suporte Elite.");
      }

      const updated = await client.query(
        "UPDATE keys SET delivered_at = NOW() WHERE id = $1 RETURNING key_value",
        [selected.rows[0].id]
      );
      key = updated.rows[0].key_value;
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }

    return res.type("html").send(`<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Elite — Sua Key</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#090b12;color:#fff;font-family:Arial,sans-serif;padding:20px;box-sizing:border-box}
main{width:100%;max-width:480px;background:#151925;border:1px solid #30384b;border-radius:16px;padding:24px;box-sizing:border-box;text-align:center}
h1{color:#e5b94b}p{color:#c4cada}.key{padding:16px;background:#090b12;border:1px solid #e5b94b;border-radius:9px;overflow-wrap:anywhere;font-weight:bold;letter-spacing:1px}
button{margin-top:14px;padding:13px 20px;border:0;border-radius:8px;background:#e5b94b;color:#111;font-weight:bold;font-size:16px}
</style>
</head>
<body><main>
<h1>👑 ELITE SCRIPTS</h1>
<p>Linkvertise confirmado! Sua Key exclusiva:</p>
<div class="key" id="key">${key}</div>
<button onclick="navigator.clipboard.writeText(document.getElementById('key').textContent).then(()=>this.textContent='Copiada!').catch(()=>alert('Selecione e copie a Key manualmente.'))">COPIAR KEY</button>
<p>Guarde sua Key. Ela pode ser ativada uma única vez e vale por 24 horas após a ativação.</p>
</main></body></html>`);
  } catch (error) {
    console.error("Erro na entrega Linkvertise:", error);
    return res.status(500).send("Erro ao entregar sua Key. Entre em contato com o suporte Elite.");
  }
});

// Ativação de Key
app.post("/api/keys/activate", async (req, res) => {
  try {
    const { key, robloxUserId } = req.body;

    if (!key || !robloxUserId) {
      return res.status(400).json({
        valid: false,
        message: "Dados incompletos."
      });
    }

    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

    const result = await pool.query(
      `UPDATE keys
       SET roblox_user_id = $1,
           activated_at = NOW(),
           expires_at = $2
       WHERE key_value = $3
       AND activated_at IS NULL
       AND delivered_at IS NOT NULL
       AND revoked = FALSE
       RETURNING id`,
      [String(robloxUserId), expiresAt, key]
    );

    if (!result.rowCount) {
      return res.status(409).json({
        valid: false,
        message: "Key inválida, revogada ou já ativada."
      });
    }

    res.json({
      valid: true,
      message: "Key ativada!",
      expiresAt
    });
  } catch(error) {
    console.error(error);
    res.status(500).json({ valid: false, message: "Erro interno." });
  }
});

// Verificação de Key
app.post("/api/keys/verify", async (req, res) => {
  try {
    const { key, robloxUserId } = req.body;

    if (!key || !robloxUserId) {
      return res.status(400).json({ valid: false });
    }

    const result = await pool.query(
      `SELECT id FROM keys
       WHERE key_value = $1
       AND roblox_user_id = $2
       AND revoked = FALSE
       AND activated_at IS NOT NULL
       AND expires_at > NOW()`,
      [key, String(robloxUserId)]
    );

    res.json({ valid: result.rowCount > 0 });
  } catch(error) {
    console.error(error);
    res.status(500).json({ valid: false });
  }
});

const PORT = process.env.PORT || 3000;

initializeDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log("Elite Key System rodando na porta " + PORT);
    });
  })
  .catch(error => {
    console.error("Falha ao iniciar:", error);
    process.exit(1);
  });
