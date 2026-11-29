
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

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS keys (
      id SERIAL PRIMARY KEY,
      key_value TEXT UNIQUE NOT NULL,
      roblox_user_id TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      activated_at TIMESTAMPTZ,
      expires_at TIMESTAMPTZ,
      revoked BOOLEAN DEFAULT FALSE
    )
  `);

  console.log("Banco de dados conectado e preparado!");
}

app.get("/", (req, res) => {
  res.send("ELITE KEY SYSTEM ONLINE");
});

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "online", database: "connected" });
  } catch {
    res.status(503).json({
      status: "error",
      database: "disconnected"
    });
  }
});

// Ativação: vincula a Key ao primeiro Roblox UserId informado.
app.post("/api/keys/activate", async (req, res) => {
  try {
    const { key, robloxUserId } = req.body;

    if (!key || !robloxUserId) {
      return res.status(400).json({
        valid: false,
        message: "Dados incompletos."
      });
    }

    const result = await pool.query(
      "SELECT * FROM keys WHERE key_value = $1",
      [key]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        valid: false,
        message: "Key não encontrada."
      });
    }

    const item = result.rows[0];

    if (item.revoked) {
      return res.status(403).json({
        valid: false,
        message: "Key revogada."
      });
    }

    if (item.activated_at) {
      return res.status(409).json({
        valid: false,
        message: "Key já foi ativada."
      });
    }

    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

    await pool.query(
      `UPDATE keys
       SET roblox_user_id = $1,
           activated_at = NOW(),
           expires_at = $2
       WHERE id = $3`,
      [String(robloxUserId), expiresAt, item.id]
    );

    res.json({
      valid: true,
      message: "Key ativada!",
      expiresAt
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ valid: false, message: "Erro interno." });
  }
});

// Verificação da Key.
app.post("/api/keys/verify", async (req, res) => {
  try {
    const { key, robloxUserId } = req.body;

    if (!key || !robloxUserId) {
      return res.status(400).json({ valid: false });
    }

    const result = await pool.query(
      `SELECT * FROM keys
       WHERE key_value = $1
       AND roblox_user_id = $2
       AND revoked = FALSE
       AND activated_at IS NOT NULL
       AND expires_at > NOW()`,
      [key, String(robloxUserId)]
    );

    res.json({
      valid: result.rows.length > 0
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ valid: false });
  }
});

const PORT = process.env.PORT || 3000;

initializeDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Elite Key System rodando na porta ${PORT}`);
    });
  })
  .catch(error => {
    console.error("Falha ao iniciar:", error);
    process.exit(1);
  });
