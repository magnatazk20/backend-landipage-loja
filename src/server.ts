import 'dotenv/config'
import express, { Request, Response, NextFunction } from 'express'
import cors from 'cors'
import crypto from 'crypto'
import mysql2, { RowDataPacket, ResultSetHeader } from 'mysql2/promise'
import bcrypt from 'bcryptjs'
import jwt from 'jsonwebtoken'

/* ═══════════════════════════════════════════════════════════
   CONFIG
═══════════════════════════════════════════════════════════ */
const PORT       = Number(process.env.PORT ?? 4000)
const JWT_SECRET = process.env.JWT_SECRET ?? 'changeme'
const CORS_ORIGINS = (process.env.CORS_ORIGINS ?? '*').split(',').map(s => s.trim())

/* ── Lumopay (mesma chave usada na plataforma principal) ─ */
const LUMO_API_KEY       = process.env.LUMO_API_KEY       ?? 'pk_69aa7a3d1a07dffe750eb533c92fabbe87974479ed791fb7ead328a56e67143d'
const LUMO_WEBHOOK_SECRET = process.env.LUMO_WEBHOOK_SECRET ?? 'sk_8910b90244b35ab56342bc3c019e569bb59abb9a90a7f69ad1dd59ce59ebd1065dc6240536d0a7b2e69496f8bac1dcdb739d22767183e2421b590f1fbfb77e39'
/* URL pública deste servidor — usada como callbackUrl para a Lumopay */
const PUBLIC_URL = (process.env.PUBLIC_URL ?? 'https://api-loja.pgl-m.com').replace(/\/$/, '')

/* ═══════════════════════════════════════════════════════════
   DATABASE
═══════════════════════════════════════════════════════════ */
const pool = mysql2.createPool({
  host:               process.env.DB_HOST     ?? 'localhost',
  port:               Number(process.env.DB_PORT ?? 3306),
  user:               process.env.DB_USER     ?? 'root',
  password:           process.env.DB_PASSWORD ?? '',
  database:           process.env.DB_NAME     ?? 'pglm',
  waitForConnections: true,
  connectionLimit:    10,
  timezone:           'Z',
})

async function bootstrapDatabase() {
  /* shop_balance na tabela users (caso não exista) */
  try {
    await pool.query(`ALTER TABLE users ADD COLUMN shop_balance DECIMAL(12,2) NOT NULL DEFAULT 0`)
    console.log('[db] shop_balance column added')
  } catch { /* já existe */ }

  /* tabela de transações da loja */
  await pool.query(`
    CREATE TABLE IF NOT EXISTS shop_balance_transactions (
      id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      user_id     INT UNSIGNED NOT NULL,
      type        ENUM('credit','debit') NOT NULL,
      amount      DECIMAL(12,2) NOT NULL,
      description VARCHAR(255)  NULL,
      created_by  INT UNSIGNED  NULL,
      created_at  DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_user (user_id),
      INDEX idx_created (created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `)
  console.log('[db] shop_balance_transactions ready')

  /* tabela de depósitos PIX da loja */
  await pool.query(`
    CREATE TABLE IF NOT EXISTS shop_deposits (
      id                      BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
      user_id                 INT UNSIGNED    NOT NULL,
      provider_transaction_id VARCHAR(200)    NULL,
      amount                  DECIMAL(12,2)   NOT NULL,
      status                  VARCHAR(50)     NOT NULL DEFAULT 'pending',
      pix_code                TEXT            NULL,
      qr_image                TEXT            NULL,
      provider_payload        LONGTEXT        NULL,
      paid_at                 DATETIME        NULL,
      created_at              DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at              DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      INDEX idx_user    (user_id),
      INDEX idx_tx      (provider_transaction_id),
      INDEX idx_status  (status)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `)
  console.log('[db] shop_deposits ready')
}

/* ═══════════════════════════════════════════════════════════
   APP
═══════════════════════════════════════════════════════════ */
const app = express()

app.use(cors({
  origin: CORS_ORIGINS.includes('*') ? '*' : CORS_ORIGINS,
  methods: ['GET','POST','PUT','DELETE','OPTIONS'],
  allowedHeaders: ['Content-Type','Authorization'],
}))
app.use(express.json())

/* ── Logging ──────────────────────────────────────────────── */
app.use((req: Request, _res: Response, next: NextFunction) => {
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.path}`)
  next()
})

/* ── Health ───────────────────────────────────────────────── */
app.get('/health', (_req, res) => res.json({ ok: true, service: 'loja-backend' }))

/* ═══════════════════════════════════════════════════════════
   AUTH MIDDLEWARE
═══════════════════════════════════════════════════════════ */
interface JwtPayload { id: number; phone?: string }

function authMiddleware(req: Request, res: Response, next: NextFunction): void {
  const header = req.headers.authorization
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Token não fornecido.' })
    return
  }
  try {
    const payload = jwt.verify(header.slice(7), JWT_SECRET) as JwtPayload
    ;(req as any).userId = payload.id
    next()
  } catch {
    res.status(401).json({ error: 'Token inválido ou expirado.' })
  }
}

function adminMiddleware(req: Request, res: Response, next: NextFunction): void {
  authMiddleware(req, res, async () => {
    const userId = (req as any).userId as number
    const [rows] = await pool.query<RowDataPacket[]>('SELECT is_admin FROM users WHERE id = ?', [userId])
    if (!rows.length || !rows[0].is_admin) {
      res.status(403).json({ error: 'Acesso restrito a administradores.' })
      return
    }
    next()
  })
}

/* ═══════════════════════════════════════════════════════════
   AUTH — LOGIN / CADASTRO
═══════════════════════════════════════════════════════════ */

/* POST /api/auth/register */
app.post('/api/auth/register', async (req: Request, res: Response): Promise<void> => {
  const { name, phone, password } = req.body as { name?: string; phone?: string; password?: string }

  if (!name || !phone || !password) {
    res.status(400).json({ error: 'Nome, telefone e senha são obrigatórios.' })
    return
  }
  if (password.length < 6) {
    res.status(400).json({ error: 'A senha deve ter no mínimo 6 caracteres.' })
    return
  }

  const cleanPhone = phone.replace(/\D/g, '')
  if (cleanPhone.length < 10) {
    res.status(400).json({ error: 'Telefone inválido.' })
    return
  }

  try {
    const [existing] = await pool.query<RowDataPacket[]>(
      'SELECT id FROM users WHERE phone = ?', [cleanPhone]
    )
    if (existing.length > 0) {
      res.status(409).json({ error: 'Telefone já cadastrado.' })
      return
    }

    const hash = await bcrypt.hash(password, 10)
    const referralCode = `U${Date.now().toString(36).toUpperCase()}${Math.floor(Math.random() * 900 + 100)}`

    const [result] = await pool.query<ResultSetHeader>(
      'INSERT INTO users (name, phone, password, referral_code) VALUES (?, ?, ?, ?)',
      [name.trim(), cleanPhone, hash, referralCode]
    )

    const userId = result.insertId
    const token  = jwt.sign({ id: userId, phone: cleanPhone }, JWT_SECRET, { expiresIn: '7d' })

    res.status(201).json({
      message: `Conta criada com sucesso! Bem-vindo, ${name}.`,
      token,
      user: { id: userId, name: name.trim(), phone: cleanPhone, is_admin: 0 },
    })
  } catch (err) {
    console.error('[register]', err)
    res.status(500).json({ error: 'Erro interno no servidor.' })
  }
})

/* POST /api/auth/login */
app.post('/api/auth/login', async (req: Request, res: Response): Promise<void> => {
  const { phone, password } = req.body as { phone?: string; password?: string }

  if (!phone || !password) {
    res.status(400).json({ error: 'Telefone e senha são obrigatórios.' })
    return
  }

  const cleanPhone = phone.replace(/\D/g, '')

  try {
    const [rows] = await pool.query<RowDataPacket[]>(
      'SELECT id, name, phone, password, is_admin FROM users WHERE phone = ?', [cleanPhone]
    )
    if (!rows.length) {
      res.status(401).json({ error: 'Telefone ou senha incorretos.' })
      return
    }

    const user  = rows[0]
    const valid = await bcrypt.compare(password, user.password as string)
    if (!valid) {
      res.status(401).json({ error: 'Telefone ou senha incorretos.' })
      return
    }

    const token = jwt.sign({ id: user.id, phone: user.phone }, JWT_SECRET, { expiresIn: '7d' })

    res.json({
      message: `Bem-vindo de volta, ${user.name}!`,
      token,
      user: { id: user.id, name: user.name, phone: user.phone, is_admin: Number(user.is_admin ?? 0) },
    })
  } catch (err) {
    console.error('[login]', err)
    res.status(500).json({ error: 'Erro interno no servidor.' })
  }
})

/* ═══════════════════════════════════════════════════════════
   USUÁRIO — SUMMARY / PERFIL
═══════════════════════════════════════════════════════════ */

/* GET /api/user/summary/:id */
app.get('/api/user/summary/:id', authMiddleware, async (req: Request, res: Response): Promise<void> => {
  const userId = Number(req.params.id)
  if (!userId) { res.status(400).json({ error: 'ID inválido.' }); return }

  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT balance, shop_balance, total_deposits FROM users WHERE id = ?', [userId]
  )
  if (!rows.length) { res.status(404).json({ error: 'Usuário não encontrado.' }); return }

  const r = rows[0]
  res.json({
    balance:       Number(r.balance       ?? 0),
    shopBalance:   Number(r.shop_balance  ?? 0),
    totalDeposits: Number(r.total_deposits ?? 0),
  })
})

/* PUT /api/auth/profile */
app.put('/api/auth/profile', authMiddleware, async (req: Request, res: Response): Promise<void> => {
  const userId  = (req as any).userId as number
  const { name, password } = req.body as { name?: string; password?: string }

  if (!name) { res.status(400).json({ error: 'Nome é obrigatório.' }); return }

  try {
    if (password && password.length >= 6) {
      const hash = await bcrypt.hash(password, 10)
      await pool.query('UPDATE users SET name = ?, password = ? WHERE id = ?', [name.trim(), hash, userId])
    } else {
      await pool.query('UPDATE users SET name = ? WHERE id = ?', [name.trim(), userId])
    }
    res.json({ ok: true, message: 'Perfil atualizado.' })
  } catch (err) {
    console.error('[profile]', err)
    res.status(500).json({ error: 'Erro interno.' })
  }
})

/* ═══════════════════════════════════════════════════════════
   SALDO DA LOJA
═══════════════════════════════════════════════════════════ */

/* GET /api/shop/balance/:userId */
app.get('/api/shop/balance/:userId', authMiddleware, async (req: Request, res: Response): Promise<void> => {
  const userId = Number(req.params.userId)
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT shop_balance AS shopBalance FROM users WHERE id = ?', [userId]
  )
  if (!rows.length) { res.status(404).json({ error: 'Usuário não encontrado.' }); return }
  res.json({ ok: true, shopBalance: Number(rows[0].shopBalance ?? 0) })
})

/* GET /api/shop/balance/:userId/history */
app.get('/api/shop/balance/:userId/history', authMiddleware, async (req: Request, res: Response): Promise<void> => {
  const userId = Number(req.params.userId)
  const limit  = Math.min(Number(req.query.limit ?? 50), 200)

  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT id, type, amount, description, created_at AS createdAt
     FROM shop_balance_transactions
     WHERE user_id = ?
     ORDER BY created_at DESC
     LIMIT ?`,
    [userId, limit]
  )
  res.json(rows)
})

/* POST /api/admin/shop/balance/credit */
app.post('/api/admin/shop/balance/credit', adminMiddleware, async (req: Request, res: Response): Promise<void> => {
  const adminId = (req as any).userId as number
  const { userId, amount, description } = req.body as { userId?: number; amount?: number; description?: string }

  if (!userId || !amount || amount <= 0) {
    res.status(400).json({ error: 'userId e amount (> 0) são obrigatórios.' })
    return
  }

  const conn = await pool.getConnection()
  try {
    await conn.beginTransaction()
    await conn.query('UPDATE users SET shop_balance = shop_balance + ? WHERE id = ?', [amount, userId])
    await conn.query(
      'INSERT INTO shop_balance_transactions (user_id, type, amount, description, created_by) VALUES (?, "credit", ?, ?, ?)',
      [userId, amount, description ?? 'Crédito manual', adminId]
    )
    const [rows] = await conn.query<RowDataPacket[]>('SELECT shop_balance AS shopBalance FROM users WHERE id = ?', [userId])
    await conn.commit()
    res.json({ ok: true, shopBalance: Number(rows[0]?.shopBalance ?? 0) })
  } catch (err) {
    await conn.rollback()
    console.error('[credit]', err)
    res.status(500).json({ error: 'Erro interno.' })
  } finally {
    conn.release()
  }
})

/* POST /api/admin/shop/balance/debit */
app.post('/api/admin/shop/balance/debit', adminMiddleware, async (req: Request, res: Response): Promise<void> => {
  const adminId = (req as any).userId as number
  const { userId, amount, description } = req.body as { userId?: number; amount?: number; description?: string }

  if (!userId || !amount || amount <= 0) {
    res.status(400).json({ error: 'userId e amount (> 0) são obrigatórios.' })
    return
  }

  const conn = await pool.getConnection()
  try {
    await conn.beginTransaction()
    const [rows] = await conn.query<RowDataPacket[]>(
      'SELECT shop_balance AS shopBalance FROM users WHERE id = ? FOR UPDATE', [userId]
    )
    const current = Number(rows[0]?.shopBalance ?? 0)
    if (current < amount) {
      await conn.rollback()
      res.status(400).json({ error: 'Saldo insuficiente.' })
      return
    }
    await conn.query('UPDATE users SET shop_balance = shop_balance - ? WHERE id = ?', [amount, userId])
    await conn.query(
      'INSERT INTO shop_balance_transactions (user_id, type, amount, description, created_by) VALUES (?, "debit", ?, ?, ?)',
      [userId, amount, description ?? 'Débito manual', adminId]
    )
    await conn.commit()
    res.json({ ok: true, shopBalance: current - amount })
  } catch (err) {
    await conn.rollback()
    console.error('[debit]', err)
    res.status(500).json({ error: 'Erro interno.' })
  } finally {
    conn.release()
  }
})

/* GET /api/admin/shop/balance/users */
app.get('/api/admin/shop/balance/users', adminMiddleware, async (_req: Request, res: Response): Promise<void> => {
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT id, name, phone, shop_balance AS shopBalance
     FROM users WHERE shop_balance > 0
     ORDER BY shop_balance DESC LIMIT 200`
  )
  res.json(rows.map(r => ({ id: r.id, name: r.name, phone: r.phone, shopBalance: Number(r.shopBalance) })))
})

/* ═══════════════════════════════════════════════════════════
   GIFT CARDS
═══════════════════════════════════════════════════════════ */

/* GET /api/shop/giftcards/:userId */
app.get('/api/shop/giftcards/:userId', authMiddleware, async (req: Request, res: Response): Promise<void> => {
  const userId = Number(req.params.userId)

  try {
    /* tenta buscar de tabela gift_cards se existir */
    const [rows] = await pool.query<RowDataPacket[]>(
      `SELECT id, user_id AS userId, name, platform, value, code, status,
              image_url AS imageUrl, created_at AS createdAt
       FROM gift_cards WHERE user_id = ? ORDER BY created_at DESC`,
      [userId]
    )
    res.json(rows)
  } catch {
    /* tabela não existe ainda — retorna vazio */
    res.json([])
  }
})

/* POST /api/admin/shop/giftcards — entregar gift card para usuário */
app.post('/api/admin/shop/giftcards', adminMiddleware, async (req: Request, res: Response): Promise<void> => {
  const { userId, name, platform, value, code, imageUrl } = req.body as {
    userId?: number; name?: string; platform?: string
    value?: number; code?: string; imageUrl?: string
  }

  if (!userId || !name || !code || !value) {
    res.status(400).json({ error: 'userId, name, code e value são obrigatórios.' })
    return
  }

  try {
    /* cria a tabela se não existir */
    await pool.query(`
      CREATE TABLE IF NOT EXISTS gift_cards (
        id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        user_id    INT UNSIGNED NOT NULL,
        name       VARCHAR(200) NOT NULL,
        platform   VARCHAR(100) NULL,
        value      DECIMAL(12,2) NOT NULL DEFAULT 0,
        code       VARCHAR(500) NOT NULL,
        status     ENUM('disponivel','usado') NOT NULL DEFAULT 'disponivel',
        image_url  VARCHAR(500) NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_user (user_id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    `)

    const [result] = await pool.query<ResultSetHeader>(
      'INSERT INTO gift_cards (user_id, name, platform, value, code, image_url) VALUES (?, ?, ?, ?, ?, ?)',
      [userId, name, platform ?? null, value, code, imageUrl ?? null]
    )
    res.status(201).json({ ok: true, id: result.insertId })
  } catch (err) {
    console.error('[giftcard-create]', err)
    res.status(500).json({ error: 'Erro interno.' })
  }
})

/* PATCH /api/admin/shop/giftcards/:id/usado — marcar como usado */
app.patch('/api/admin/shop/giftcards/:id/usado', adminMiddleware, async (req: Request, res: Response): Promise<void> => {
  const id = Number(req.params.id)
  await pool.query('UPDATE gift_cards SET status = "usado" WHERE id = ?', [id])
  res.json({ ok: true })
})

/* ═══════════════════════════════════════════════════════════
   DEPÓSITO PIX — loja (credita shop_balance)
═══════════════════════════════════════════════════════════ */

/* POST /api/shop/deposit
   Body: { userId: number, amount: number }
   Cria cobrança PIX na Lumopay e salva em shop_deposits.
   Quando o webhook confirmar o pagamento, o shop_balance é creditado.
*/
app.post('/api/shop/deposit', authMiddleware, async (req: Request, res: Response): Promise<void> => {
  const userId = (req as any).userId as number
  const { amount } = req.body as { amount?: number }

  const parsedAmount = Number(amount)

  if (!Number.isFinite(parsedAmount) || parsedAmount <= 0) {
    res.status(400).json({ error: 'Valor de depósito inválido.' })
    return
  }
  if (parsedAmount > 5000) {
    res.status(400).json({ error: 'Valor máximo por depósito: R$ 5.000,00.' })
    return
  }

  try {
    /* busca dados do usuário para a Lumopay */
    const [userRows] = await pool.query<RowDataPacket[]>(
      'SELECT id, name, phone FROM users WHERE id = ?',
      [userId]
    )
    if (!userRows.length) {
      res.status(404).json({ error: 'Usuário não encontrado.' })
      return
    }
    const user = userRows[0] as { id: number; name: string; phone: string }

    /* monta payload Lumopay (mesma estrutura da plataforma principal) */
    const payload = {
      amount:               Math.round(parsedAmount),   /* inteiro = reais */
      customerEmail:        `user${user.id}@loja.pgl-m.com`,
      customerName:         user.name,
      customerDocument:     '11615845445',
      customerDocumentType: 'cpf',
      customerPhone:        (user.phone || '').replace(/\D/g, '') || '11999998888',
      description:          `Depósito loja PGLM - usuário #${user.id}`,
      callbackUrl:          `${PUBLIC_URL}/api/shop/deposit/webhook`,
      metadata: {
        userId:  user.id,
        source:  'loja',
      },
    }

    const lumoResponse = await fetch('https://api.lumopayment.com/api/payments/transactions', {
      method:  'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key':    LUMO_API_KEY,
      },
      body: JSON.stringify(payload),
    })

    const lumoData = await lumoResponse.json() as any

    if (!lumoResponse.ok || !lumoData?.success) {
      res.status(502).json({
        error:    'Falha ao criar cobrança PIX.',
        provider: lumoData,
      })
      return
    }

    /* extrai dados relevantes */
    const transactionId =
      lumoData?.data?.id ??
      lumoData?.data?.transaction_id ??
      lumoData?.data?.payment_data?.transaction_id ??
      null

    const qrCode =
      lumoData?.data?.payment_data?.qr_code ??
      lumoData?.data?.payment_data?.pix_code ??
      ''

    const qrImage =
      lumoData?.data?.payment_data?.qr_code_image ??
      lumoData?.data?.payment_data?.qr_code_base64 ??
      ''

    const providerStatus = String(lumoData?.data?.status ?? lumoData?.status ?? 'pending')

    /* salva na tabela shop_deposits */
    const [insertResult] = await pool.query<ResultSetHeader>(
      `INSERT INTO shop_deposits
       (user_id, provider_transaction_id, amount, status, pix_code, qr_image, provider_payload)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        userId,
        transactionId ? String(transactionId) : null,
        parsedAmount,
        providerStatus,
        qrCode   || null,
        qrImage  || null,
        JSON.stringify(lumoData),
      ]
    )

    res.json({
      ok:            true,
      message:       'Cobrança PIX criada. Após confirmação o saldo será creditado automaticamente.',
      depositId:     insertResult.insertId,
      transactionId,
      amount:        parsedAmount,
      qrCode,
      provider:      lumoData,
    })

  } catch (err) {
    console.error('[shop-deposit-create]', err)
    res.status(500).json({ error: 'Erro interno ao criar cobrança.' })
  }
})

/* POST /api/shop/deposit/webhook
   Chamado pela Lumopay quando o pagamento é confirmado.
   Valida assinatura HMAC, credita shop_balance, registra em shop_balance_transactions.
*/
app.post('/api/shop/deposit/webhook', express.raw({ type: '*/*' }), async (req: Request, res: Response): Promise<void> => {
  try {
    /* ── validação da assinatura ──────────────────────────── */
    const signatureHeader = req.headers['x-signature']
    const signature = Array.isArray(signatureHeader) ? signatureHeader[0] : (signatureHeader ?? '')

    const rawBody: Buffer = Buffer.isBuffer(req.body)
      ? req.body
      : Buffer.from(typeof req.body === 'string' ? req.body : JSON.stringify(req.body ?? ''))

    const calculated = crypto
      .createHmac('sha256', LUMO_WEBHOOK_SECRET)
      .update(rawBody)
      .digest('hex')

    if (
      !signature ||
      signature.length !== calculated.length ||
      !crypto.timingSafeEqual(Buffer.from(calculated), Buffer.from(String(signature)))
    ) {
      console.warn('[shop-deposit-webhook] assinatura inválida')
      res.status(401).send('Assinatura inválida')
      return
    }

    /* ── parseia payload ──────────────────────────────────── */
    const data = JSON.parse(rawBody.toString('utf8')) as any

    const status = String(data?.status ?? '').toLowerCase()
    const isPaid = status === 'paid' || status === 'payment.paid'

    const providerTxId =
      data?.id ??
      data?.transaction_id ??
      data?.data?.id ??
      data?.data?.transaction_id ??
      data?.payment_data?.transaction_id ??
      data?.data?.payment_data?.transaction_id ??
      null

    if (!providerTxId) {
      console.warn('[shop-deposit-webhook] sem transaction_id no payload')
      res.status(200).send('ok')
      return
    }

    /* ── busca depósito correspondente ───────────────────── */
    const [depositRows] = await pool.query<RowDataPacket[]>(
      'SELECT id, status, user_id, amount FROM shop_deposits WHERE provider_transaction_id = ? LIMIT 1',
      [String(providerTxId)]
    )

    if (!depositRows.length) {
      console.warn('[shop-deposit-webhook] depósito não encontrado para tx:', providerTxId)
      res.status(200).send('ok')
      return
    }

    const deposit = depositRows[0] as { id: number; status: string; user_id: number; amount: number }

    /* ── atualiza status do depósito ─────────────────────── */
    await pool.query(
      `UPDATE shop_deposits
       SET status = ?, provider_payload = ?,
           paid_at = CASE WHEN ? = 1 AND paid_at IS NULL THEN NOW() ELSE paid_at END,
           updated_at = NOW()
       WHERE id = ?`,
      [status, JSON.stringify(data), isPaid ? 1 : 0, deposit.id]
    )

    /* ── credita shop_balance (apenas uma vez) ───────────── */
    const wasAlreadyPaid = deposit.status === 'paid' || deposit.status === 'payment.paid'
    if (isPaid && !wasAlreadyPaid) {
      const depositAmount = Number(deposit.amount)

      const conn = await pool.getConnection()
      try {
        await conn.beginTransaction()

        /* credita shop_balance */
        await conn.query(
          'UPDATE users SET shop_balance = shop_balance + ? WHERE id = ?',
          [depositAmount, deposit.user_id]
        )

        /* registra na tabela de transações da loja */
        await conn.query(
          `INSERT INTO shop_balance_transactions
           (user_id, type, amount, description, created_by)
           VALUES (?, 'credit', ?, ?, NULL)`,
          [
            deposit.user_id,
            depositAmount,
            `Depósito PIX confirmado — ID ${deposit.id}`,
          ]
        )

        await conn.commit()
        console.log(`[shop-deposit-webhook] shop_balance +${depositAmount} para user #${deposit.user_id}`)
      } catch (txErr) {
        await conn.rollback()
        console.error('[shop-deposit-webhook] erro ao creditar saldo:', txErr)
        res.status(500).send('Erro ao creditar saldo')
        return
      } finally {
        conn.release()
      }
    }

    res.status(200).send('ok')

  } catch (err) {
    console.error('[shop-deposit-webhook]', err)
    res.status(500).send('Erro interno')
  }
})

/* GET /api/shop/deposit/history — histórico de depósitos do usuário */
app.get('/api/shop/deposit/history', authMiddleware, async (req: Request, res: Response): Promise<void> => {
  const userId = (req as any).userId as number
  const limit  = Math.min(Number(req.query.limit ?? 30), 100)

  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT id, amount, status, pix_code IS NOT NULL AS hasPix,
            paid_at AS paidAt, created_at AS createdAt
     FROM shop_deposits
     WHERE user_id = ?
     ORDER BY created_at DESC
     LIMIT ?`,
    [userId, limit]
  )

  res.json({ ok: true, deposits: rows })
})

/* ═══════════════════════════════════════════════════════════
   404
═══════════════════════════════════════════════════════════ */
app.use((req: Request, res: Response) => {
  res.status(404).json({ ok: false, error: `Rota não encontrada: ${req.method} ${req.path}` })
})

/* ═══════════════════════════════════════════════════════════
   START
═══════════════════════════════════════════════════════════ */
bootstrapDatabase()
  .then(() => {
    app.listen(PORT, () => console.log(`[loja-backend] rodando na porta ${PORT}`))
  })
  .catch(err => {
    console.error('[bootstrap] erro fatal:', err)
    process.exit(1)
  })
