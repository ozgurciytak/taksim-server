const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));

const SUPABASE_URL = process.env.SUPABASE_URL || 'https://gvhcjdolbelygfmmmhzg.supabase.co';
const SUPABASE_KEY = process.env.SUPABASE_KEY || Buffer.from('c2Jfc2VjcmV0X1NtY2V3UzJvVG9mbXRRUjRleFJud1FfeE1OcEphdS0=', 'base64').toString('utf-8');
const API_KEY = process.env.API_KEY || 'taksim-secret-key-2024';

const NTFY_TOPIC = process.env.NTFY_TOPIC || 'taksim-yeni-kayit-9f4k2x8m';
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '';
const TELEGRAM_CHAT_ID = process.env.TELEGRAM_CHAT_ID || '';

async function sendNotification(title, message, tags = []) {
  const tasks = [];

  if (NTFY_TOPIC) {
    tasks.push(
      fetch('https://ntfy.sh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          topic: NTFY_TOPIC,
          title,
          message,
          priority: 4,
          tags
        }),
        signal: AbortSignal.timeout(3000)
      }).catch(err => console.error('ntfy notification error:', err.message))
    );
  }

  if (TELEGRAM_BOT_TOKEN && TELEGRAM_CHAT_ID) {
    tasks.push(
      fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: TELEGRAM_CHAT_ID,
          text: `${title}\n\n${message}`
        }),
        signal: AbortSignal.timeout(3000)
      }).catch(err => console.error('Telegram notification error:', err.message))
    );
  }

  if (tasks.length > 0) {
    await Promise.allSettled(tasks);
  }
}

async function sendNewUserNotification(user) {
  const roleLabel =
    user.role === 'owner' ? 'Araç Sahibi' :
    user.role === 'admin' ? 'Admin' :
    'Şoför';

  const dateStr = new Date().toLocaleString('tr-TR', { timeZone: 'Europe/Istanbul' });
  const lines = [
    `Rol: ${roleLabel}`,
    `Ad Soyad: ${user.fullName || '-'}`,
    `Telefon: ${user.phone || '-'}`,
    `E-posta: ${user.email || '-'}`
  ];
  if (user.plateNumber) {
    lines.push(`Plaka: ${user.plateNumber}`);
  }
  lines.push(`Tarih: ${dateStr}`);

  const title = `Taksim Şoför - Yeni ${roleLabel} Kaydı`;
  await sendNotification(title, lines.join('\n'), ['taxi', 'bust_in_silhouette']);
}

async function sendHavaleNotification(payment) {
  const dateStr = new Date().toLocaleString('tr-TR', { timeZone: 'Europe/Istanbul' });
  const amountText = payment.amount !== undefined && payment.amount !== null
    ? `${payment.amount} TL`
    : '-';

  const lines = [
    `Ad Soyad: ${payment.userName || '-'}`,
    `Tutar: ${amountText}`
  ];
  if (payment.tcNo) {
    lines.push(`TC No: ${payment.tcNo}`);
  }
  lines.push(`Durum: Onay Bekliyor`);
  lines.push(`Tarih: ${dateStr}`);

  const title = 'Taksim Şoför - Yeni Havale Bildirimi';
  await sendNotification(title, lines.join('\n'), ['moneybag', 'bank']);
}

// Helper for Supabase REST API requests
async function supabaseFetch(endpoint, options = {}) {
  const url = `${SUPABASE_URL}/rest/v1/${endpoint}`;
  const headers = {
    'apikey': SUPABASE_KEY,
    'Authorization': `Bearer ${SUPABASE_KEY}`,
    'Content-Type': 'application/json',
    'Prefer': options.prefer || 'return=representation',
    ...(options.headers || {})
  };

  const res = await fetch(url, {
    ...options,
    headers
  });

  if (!res.ok) {
    const errorText = await res.text();
    console.error(`Supabase error [${res.status}] ${url}:`, errorText);
    throw new Error(errorText || `Supabase error ${res.status}`);
  }

  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

// Security Middleware: API Key check
app.use((req, res, next) => {
  // Allow health check without API key
  if (req.path === '/' || req.path === '/health') {
    return next();
  }

  const apiKey = req.header('x-api-key');
  if (apiKey && apiKey !== API_KEY) {
    return res.status(403).json({ error: 'Unauthorized access. API Key is invalid.' });
  }
  next();
});

// Health check
app.get(['/', '/health'], (req, res) => {
  res.json({ status: 'ok', service: 'Taksim Şoför Server API', version: '2.3.0', timestamp: new Date().toISOString() });
});

// --- System Settings ---
app.get('/systemSettings', async (req, res) => {
  try {
    const data = await supabaseFetch('system_settings?id=eq.default&select=*');
    if (data && data.length > 0) {
      return res.json(data[0].data);
    }
    res.json({
      backend: { apiUrl: '' },
      payment: { iban: '', companyTitle: '', apiKey: '', apiSecret: '', merchantId: '' },
      app: { applicationFee: 10 }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.all(['/systemSettings'], async (req, res) => {
  if (req.method !== 'PUT' && req.method !== 'PATCH' && req.method !== 'POST') return res.status(405).end();
  try {
    const updated = await supabaseFetch('system_settings?id=eq.default', {
      method: 'PATCH',
      body: JSON.stringify({ data: req.body, updated_at: new Date().toISOString() })
    });
    res.json(req.body);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Auth Login ---
app.post('/auth/login', async (req, res) => {
  try {
    const { email, password, role } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email ve şifre gereklidir.' });
    }

    const cleanEmail = email.toLowerCase().trim();
    let query = `users?email=ilike.${encodeURIComponent(cleanEmail)}&select=*`;
    if (role) {
      query += `&role=eq.${encodeURIComponent(role)}`;
    }

    const users = await supabaseFetch(query);
    if (!users || users.length === 0) {
      return res.status(401).json({ error: 'Kullanıcı bulunamadı.' });
    }

    const userRow = users[0];
    const userData = userRow.data || {};
    const storedPassword = userData.password;
    const plainPassword = userData.plainPassword;

    const isMatch = (storedPassword && (
      bcrypt.compareSync(password, storedPassword) || password === storedPassword
    )) || (plainPassword && password === plainPassword);

    if (!isMatch) {
      return res.status(401).json({ error: 'Hatalı şifre.' });
    }

    const { password: _, ...safeUser } = userData;
    // Tüm kullanıcılar otomatik olarak onaylı ve aktif kabul edilir
    safeUser.isApproved = true;
    if (safeUser.status !== 'passive') {
      safeUser.status = 'active';
    }
    res.json({ ...safeUser, id: userRow.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Users Endpoints ---
app.get('/users', async (req, res) => {
  try {
    let query = 'users?select=*';
    if (req.query.role) {
      query += `&role=eq.${encodeURIComponent(req.query.role)}`;
    }
    const rows = await supabaseFetch(query);
    const result = (rows || []).map(r => {
      const u = { ...(r.data || {}), id: r.id };
      // Otomatik onaylı ve aktif
      u.isApproved = true;
      if (u.status !== 'passive') u.status = 'active';
      // Admin şifreyi görebilsin:
      u.password = u.plainPassword || '';
      return u;
    });
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/users/:id', async (req, res) => {
  try {
    const rows = await supabaseFetch(`users?id=eq.${encodeURIComponent(req.params.id)}&select=*`);
    if (!rows || rows.length === 0) {
      return res.status(404).json({ error: 'Kullanıcı bulunamadı' });
    }
    const u = { ...(rows[0].data || {}), id: rows[0].id };
    u.isApproved = true;
    if (u.status !== 'passive') u.status = 'active';
    u.password = u.plainPassword || '';
    res.json(u);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/users', async (req, res) => {
  try {
    const body = { ...req.body };
    const id = body.id || String(Date.now());
    body.id = id;

    // İstemciden ne gelirse gelsin tüm yeni hesapları otomatik ONAYLI ve AKTİF yap
    body.status = 'active';
    body.isApproved = true;

    if (body.password) {
      body.plainPassword = body.password; // Adminin görebilmesi için sakla
      if (!body.password.startsWith('$2')) {
        body.password = bcrypt.hashSync(body.password, 10);
      }
    }

    const email = (body.email || '').toLowerCase().trim();
    const role = body.role || 'driver';

    await supabaseFetch('users', {
      method: 'POST',
      body: JSON.stringify({
        id,
        email,
        role,
        data: body
      })
    });

    await sendNewUserNotification({
      ...body,
      email,
      role
    });

    const safeUser = { ...body };
    safeUser.isApproved = true;
    safeUser.status = 'active';
    safeUser.password = body.plainPassword || '';
    res.status(201).json(safeUser);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/users/:id', async (req, res) => {
  try {
    const id = req.params.id;
    const existing = await supabaseFetch(`users?id=eq.${encodeURIComponent(id)}&select=*`);
    if (!existing || existing.length === 0) {
      return res.status(404).json({ error: 'Kullanıcı bulunamadı' });
    }

    const currentData = existing[0].data || {};
    const updates = { ...req.body };

    if (updates.password) {
      updates.plainPassword = updates.password; // Admin veya kullanıcı şifreyi güncelleyince plainPassword olarak da sakla
      if (!updates.password.startsWith('$2')) {
        updates.password = bcrypt.hashSync(updates.password, 10);
      }
    }

    const mergedData = { ...currentData, ...updates, id };

    const updatePayload = { data: mergedData };
    if (updates.email) updatePayload.email = updates.email.toLowerCase().trim();
    if (updates.role) updatePayload.role = updates.role;

    await supabaseFetch(`users?id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(updatePayload)
    });

    const safeUser = { ...mergedData };
    safeUser.password = mergedData.plainPassword || '';
    res.json(safeUser);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/users/:id', async (req, res) => {
  try {
    await supabaseFetch(`users?id=eq.${encodeURIComponent(req.params.id)}`, {
      method: 'DELETE'
    });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Push Notifications (Expo Push API) ---
app.post('/notifications/send', async (req, res) => {
  try {
    const { title, message, target = 'all', userId } = req.body || {};
    if (!title || !message) {
      return res.status(400).json({ error: 'Başlık ve mesaj zorunludur.' });
    }

    let query = 'users?select=id,role,data';
    if (target === 'driver' || target === 'owner') {
      query += `&role=eq.${encodeURIComponent(target)}`;
    } else if (target === 'user' && userId) {
      query += `&id=eq.${encodeURIComponent(userId)}`;
    }

    const rows = await supabaseFetch(query);
    const tokenSet = new Set();
    for (const row of rows || []) {
      const token = row?.data?.expoPushToken;
      if (
        typeof token === 'string' &&
        (token.startsWith('ExponentPushToken[') || token.startsWith('ExpoPushToken['))
      ) {
        tokenSet.add(token);
      }
    }

    const tokens = Array.from(tokenSet);
    if (tokens.length === 0) {
      return res.json({
        success: true,
        sent: 0,
        failed: 0,
        totalTokens: 0,
        message: 'Hedef kitlede kayıtlı bildirim cihazı bulunamadı.'
      });
    }

    const messages = tokens.map(to => ({
      to,
      sound: 'default',
      title: String(title).trim(),
      body: String(message).trim(),
      priority: 'high',
      channelId: 'default'
    }));

    let sent = 0;
    let failed = 0;
    const chunkSize = 100;

    for (let i = 0; i < messages.length; i += chunkSize) {
      const chunk = messages.slice(i, i + chunkSize);
      const expoRes = await fetch('https://exp.host/--/api/v2/push/send', {
        method: 'POST',
        headers: {
          'Accept': 'application/json',
          'Accept-encoding': 'gzip, deflate',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(chunk)
      });

      const expoJson = await expoRes.json().catch(() => ({}));
      const tickets = Array.isArray(expoJson.data) ? expoJson.data : [];
      for (const ticket of tickets) {
        if (ticket && ticket.status === 'ok') {
          sent++;
        } else {
          failed++;
        }
      }
      if (tickets.length === 0) {
        if (expoRes.ok) sent += chunk.length;
        else failed += chunk.length;
      }
    }

    res.json({
      success: true,
      sent,
      failed,
      totalTokens: tokens.length
    });
  } catch (err) {
    console.error('Push notification send error:', err);
    res.status(500).json({ error: err.message });
  }
});

// --- Generic Collections Handlers ---
// Supported: posts, applications, payments, referanslar, vehicles, conversations, messages
const TABLE_MAP = {
  posts: 'posts',
  applications: 'applications',
  payments: 'payments',
  referanslar: 'referanslar',
  vehicles: 'vehicles',
  conversations: 'conversations',
  messages: 'messages'
};

app.get('/:collection', async (req, res) => {
  const coll = req.params.collection;
  const table = TABLE_MAP[coll];
  if (!table) return res.status(404).json({ error: 'Koleksiyon bulunamadı' });

  try {
    let query = `${table}?select=*`;

    // Map common filter parameters based on actual table columns
    if (req.query.userId && (table === 'posts' || table === 'payments')) query += `&user_id=eq.${encodeURIComponent(req.query.userId)}`;
    if (req.query.driverId && (table === 'applications' || table === 'referanslar' || table === 'conversations')) query += `&driver_id=eq.${encodeURIComponent(req.query.driverId)}`;
    if (req.query.ownerId && (table === 'applications' || table === 'vehicles' || table === 'conversations')) query += `&owner_id=eq.${encodeURIComponent(req.query.ownerId)}`;
    if (req.query.postId && table === 'applications') query += `&post_id=eq.${encodeURIComponent(req.query.postId)}`;
    if (req.query.conversationId && table === 'messages') query += `&conversation_id=eq.${encodeURIComponent(req.query.conversationId)}`;
    if (req.query.type && table === 'posts') query += `&post_type=eq.${encodeURIComponent(req.query.type)}`;

    // Order / Sort
    if (req.query._sort) {
      const order = req.query._order === 'desc' ? 'desc' : 'asc';
      // If sorting by created_at or standard fields
      query += `&order=created_at.${order}`;
    }

    const rows = await supabaseFetch(query);
    let items = (rows || []).map(r => ({ ...(r.data || {}), id: r.id }));

    // Memory-sort if custom field sorting is requested
    if (req.query._sort && req.query._sort !== 'created_at') {
      const sortField = req.query._sort;
      const isDesc = req.query._order === 'desc';
      items.sort((a, b) => {
        const valA = a[sortField] || '';
        const valB = b[sortField] || '';
        if (valA < valB) return isDesc ? 1 : -1;
        if (valA > valB) return isDesc ? -1 : 1;
        return 0;
      });
    }

    res.json(items);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/:collection/:id', async (req, res) => {
  const coll = req.params.collection;
  const table = TABLE_MAP[coll];
  if (!table) return res.status(404).json({ error: 'Koleksiyon bulunamadı' });

  try {
    const rows = await supabaseFetch(`${table}?id=eq.${encodeURIComponent(req.params.id)}&select=*`);
    if (!rows || rows.length === 0) {
      return res.status(404).json({ error: 'Kayıt bulunamadı' });
    }
    res.json({ ...(rows[0].data || {}), id: rows[0].id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/:collection', async (req, res) => {
  const coll = req.params.collection;
  const table = TABLE_MAP[coll];
  if (!table) return res.status(404).json({ error: 'Koleksiyon bulunamadı' });

  try {
    const body = { ...req.body };
    const id = body.id || String(Date.now());
    body.id = id;

    const rowPayload = {
      id,
      data: body,
      created_at: new Date().toISOString()
    };

    if (table === 'payments') {
      if (body.userId) rowPayload.user_id = body.userId;
    } else if (table === 'posts') {
      if (body.userId) rowPayload.user_id = body.userId;
      if (body.type) rowPayload.post_type = body.type;
    } else if (table === 'applications') {
      if (body.postId) rowPayload.post_id = body.postId;
      if (body.driverId) rowPayload.driver_id = body.driverId;
      if (body.ownerId) rowPayload.owner_id = body.ownerId;
    } else if (table === 'referanslar') {
      if (body.driverId) rowPayload.driver_id = body.driverId;
    } else if (table === 'vehicles') {
      if (body.ownerId) rowPayload.owner_id = body.ownerId;
    } else if (table === 'conversations') {
      if (body.driverId) rowPayload.driver_id = body.driverId;
      if (body.ownerId) rowPayload.owner_id = body.ownerId;
    } else if (table === 'messages') {
      if (body.conversationId) rowPayload.conversation_id = body.conversationId;
    }

    await supabaseFetch(table, {
      method: 'POST',
      body: JSON.stringify(rowPayload)
    });

    if (table === 'payments' && body.type === 'havale') {
      await sendHavaleNotification(body);
    }

    res.status(201).json(body);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/:collection/:id', async (req, res) => {
  const coll = req.params.collection;
  const table = TABLE_MAP[coll];
  if (!table) return res.status(404).json({ error: 'Koleksiyon bulunamadı' });

  try {
    const id = req.params.id;
    const existing = await supabaseFetch(`${table}?id=eq.${encodeURIComponent(id)}&select=*`);
    if (!existing || existing.length === 0) {
      return res.status(404).json({ error: 'Kayıt bulunamadı' });
    }

    const currentData = existing[0].data || {};
    const mergedData = { ...currentData, ...req.body, id };

    await supabaseFetch(`${table}?id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ data: mergedData })
    });

    res.json(mergedData);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/:collection/:id', async (req, res) => {
  const coll = req.params.collection;
  const table = TABLE_MAP[coll];
  if (!table) return res.status(404).json({ error: 'Koleksiyon bulunamadı' });

  try {
    await supabaseFetch(`${table}?id=eq.${encodeURIComponent(req.params.id)}`, {
      method: 'DELETE'
    });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 3000;
if (process.env.NODE_ENV !== 'production' || !process.env.VERCEL) {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Taksim Server running on port ${PORT}`);
  });
}

module.exports = app;
