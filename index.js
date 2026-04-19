/**
 * InsightIQ — Backend Server
 * Handles: Stripe checkout, user auth (JWT), Anthropic API proxy
 * 
 * Stack: Node.js + Express
 * Deploy to: Railway, Render, or Fly.io (see README)
 */

const express = require('express');
const cors = require('cors');
const Stripe = require('stripe');
const Anthropic = require('@anthropic-ai/sdk');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');

const app = express();

// ── ENV (set these in your deployment environment) ──
const STRIPE_SECRET_KEY     = process.env.STRIPE_SECRET_KEY;      // sk_live_...
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET;  // whsec_...
const STRIPE_PRICE_ID       = process.env.STRIPE_PRICE_ID;        // price_... (one-time $49)
const ANTHROPIC_API_KEY     = process.env.ANTHROPIC_API_KEY;      // sk-ant-...
const JWT_SECRET            = process.env.JWT_SECRET;             // any long random string
const FRONTEND_URL          = process.env.FRONTEND_URL || 'http://localhost:3000';
const PORT                  = process.env.PORT || 4000;

const stripe    = new Stripe(STRIPE_SECRET_KEY);
const anthropic = new Anthropic({ apiKey: ANTHROPIC_API_KEY });

// ── IN-MEMORY USER STORE (replace with Postgres/MongoDB in production) ──
// Schema: { id, email, passwordHash, paid, createdAt }
const users = new Map();

// ── MIDDLEWARE ──
app.use(cors({ origin: FRONTEND_URL }));

// Stripe webhooks need raw body
app.use('/webhook', express.raw({ type: 'application/json' }));
app.use(express.json());

// ── AUTH MIDDLEWARE ──
function requireAuth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Missing token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function requirePaid(req, res, next) {
  const user = users.get(req.user.id);
  if (!user?.paid) return res.status(403).json({ error: 'Purchase required' });
  next();
}

// ════════════════════════════════════════
//  AUTH ROUTES
// ════════════════════════════════════════

// POST /auth/register
app.post('/auth/register', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });

  const existing = [...users.values()].find(u => u.email === email);
  if (existing) return res.status(409).json({ error: 'Email already registered' });

  const id = uuidv4();
  const passwordHash = await bcrypt.hash(password, 10);
  users.set(id, { id, email, passwordHash, paid: false, createdAt: new Date() });

  const token = jwt.sign({ id, email }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, email, paid: false });
});

// POST /auth/login
app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const user = [...users.values()].find(u => u.email === email);
  if (!user) return res.status(401).json({ error: 'Invalid email or password' });

  const valid = await bcrypt.compare(password, user.passwordHash);
  if (!valid) return res.status(401).json({ error: 'Invalid email or password' });

  const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, email: user.email, paid: user.paid });
});

// GET /auth/me  — verify token + return status
app.get('/auth/me', requireAuth, (req, res) => {
  const user = users.get(req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ email: user.email, paid: user.paid });
});

// ════════════════════════════════════════
//  STRIPE ROUTES
// ════════════════════════════════════════

// POST /payments/checkout  — create Stripe checkout session
app.post('/payments/checkout', requireAuth, async (req, res) => {
  const user = users.get(req.user.id);
  if (user.paid) return res.status(400).json({ error: 'Already purchased' });

  const session = await stripe.checkout.sessions.create({
    payment_method_types: ['card'],
    mode: 'payment',
    line_items: [{
      price: STRIPE_PRICE_ID,
      quantity: 1,
    }],
    customer_email: user.email,
    metadata: { userId: user.id },
    success_url: `${FRONTEND_URL}?payment=success`,
    cancel_url:  `${FRONTEND_URL}?payment=cancelled`,
  });

  res.json({ url: session.url });
});

// POST /webhook  — Stripe webhook to confirm payment
app.post('/webhook', (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;

  try {
    event = stripe.webhooks.constructEvent(req.body, sig, STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    console.error('Webhook signature failed:', err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    const userId = session.metadata?.userId;
    if (userId && users.has(userId)) {
      users.get(userId).paid = true;
      console.log(`✓ Payment confirmed for user ${userId}`);
    }
  }

  res.json({ received: true });
});

// ════════════════════════════════════════
//  AI PROXY ROUTE (keeps API key server-side)
// ════════════════════════════════════════

const SYSTEM_PROMPT = `You are a market research analyst specialized in helping small business owners. 
Provide concise, actionable insights. Use ### headers for sections. Use bullet points where helpful. 
Focus on practical, specific advice — not generic platitudes. Keep responses under 400 words.`;

// POST /ai/research  — proxies to Anthropic, API key never exposed to client
app.post('/ai/research', requireAuth, requirePaid, async (req, res) => {
  const { prompt } = req.body;
  if (!prompt) return res.status(400).json({ error: 'Prompt required' });

  try {
    const message = await anthropic.messages.create({
      model: 'claude-sonnet-4-20250514',
      max_tokens: 1000,
      system: SYSTEM_PROMPT,
      messages: [{ role: 'user', content: prompt }],
    });

    const text = message.content.map(b => b.text || '').join('');
    res.json({ result: text });
  } catch (err) {
    console.error('Anthropic error:', err);
    res.status(500).json({ error: 'AI request failed' });
  }
});

// ── START ──
app.listen(PORT, () => console.log(`InsightIQ server running on port ${PORT}`));
