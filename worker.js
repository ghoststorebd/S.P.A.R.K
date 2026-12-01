/**
 * Ghost Tournament BD - Cloudflare Worker wallet & support backend
 *
 * Required Worker secrets/vars:
 * FIREBASE_DATABASE_URL, FIREBASE_API_KEY, FIREBASE_CLIENT_EMAIL,
 * FIREBASE_PRIVATE_KEY, ADMIN_UID
 *
 * This Worker uses Firebase service-account access on the server only.
 * Never put FIREBASE_PRIVATE_KEY in index.html or admin.html.
 */
let cachedAccessToken = null;
let cachedAccessTokenUntil = 0;

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Max-Age": "86400"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders }
  });
}

function cleanKey(value, label = "key") {
  const s = String(value || "");
  if (!s || /[.#$\(\)/]/.test(s) || s.length > 180) throw new Error(`Invalid ${label}`);
  return s;
}

function b64url(bytes) {
  let binary = "";
  for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function pemToBytes(pem) {
  const normalizedPem = String(pem || "").replace(/\\n/g, "\n");
  const body = normalizedPem.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g, "");
  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function nowDhaka() {
  return new Date().toLocaleString("en-GB", { timeZone: "Asia/Dhaka" });
}

async function googleAccessToken(env) {
  if (cachedAccessToken && Date.now() < cachedAccessTokenUntil) return cachedAccessToken;
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const payload = b64url(new TextEncoder().encode(JSON.stringify({
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  })));
  const unsigned = `${header}.${payload}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToBytes(env.FIREBASE_PRIVATE_KEY),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  const assertion = `${unsigned}.${b64url(signature)}`;
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });
  const data = await response.json();
  if (!response.ok || !data.access_token) throw new Error("Could not obtain Firebase server access token");
  cachedAccessToken = data.access_token;
  cachedAccessTokenUntil = Date.now() + Math.max(60, (data.expires_in || 3600) - 120) * 1000;
  return cachedAccessToken;
}

async function verifyFirebaseUser(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const match = auth.match(/^Bearer\s+(.+)$/i);
  if (!match) throw new Error("Please sign in first");
  const response = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(env.FIREBASE_API_KEY)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken: match[1] })
    }
  );
  const data = await response.json();
  const user = data.users && data.users[0];
  if (!response.ok || !user || !user.localId || user.disabled) throw new Error("Invalid or expired login session");
  return { uid: user.localId, email: user.email || "" };
}

async function readRoot(env, token) {
  const base = env.FIREBASE_DATABASE_URL.replace(/\/$/, "");
  const response = await fetch(`${base}/.json`, {
    headers: { Authorization: `Bearer ${token}`, "X-Firebase-ETag": "true" }
  });
  if (!response.ok) throw new Error(`Firebase read failed (${response.status})`);
  return { data: (await response.json()) || {}, etag: response.headers.get("ETag") };
}

async function commitRoot(env, token, etag, data) {
  const base = env.FIREBASE_DATABASE_URL.replace(/\/$/, "");
  const response = await fetch(`${base}/.json`, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      "If-Match": etag
    },
    body: JSON.stringify(data)
  });
  if (response.status === 412) return false;
  if (!response.ok) throw new Error(`Firebase save failed (${response.status}): ${await response.text()}`);
  return true;
}

function newKey() {
  return `-${Date.now().toString(36)}${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
}

async function transactRoot(env, mutate) {
  const token = await googleAccessToken(env);
  for (let attempt = 0; attempt < 7; attempt++) {
    const snapshot = await readRoot(env, token);
    const root = snapshot.data;
    const result = mutate(root);
    if (result && result.noCommit) return result.value;
    const saved = await commitRoot(env, token, snapshot.etag, root);
    if (saved) return result && Object.prototype.hasOwnProperty.call(result, "value") ? result.value : result;
  }
  throw new Error("Database is busy. Please try again.");
}

function money(value, label = "amount") {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0 || Math.round(n * 100) !== n * 100 || n > 10000000) {
    throw new Error(`Invalid ${label}`);
  }
  return n;
}

function ensureObject(parent, key) {
  if (!parent[key] || typeof parent[key] !== "object") parent[key] = {};
  return parent[key];
}

async function handleJoin(request, env, user) {
  const body = await request.json();
  const tid = cleanKey(body.tournamentId, "tournament ID");
  const playerName = String(body.playerName || "").trim().slice(0, 80);
  const gameId = String(body.gameId || "").trim().slice(0, 60);
  const ign = String(body.ign || "").trim().slice(0, 80);
  const whatsapp = String(body.whatsapp || "").trim().slice(0, 40);
  if (!playerName || !gameId || !ign) throw new Error("Player Name, Game ID and IGN are required");

  return await transactRoot(env, root => {
    const users = ensureObject(root, "users");
    const tournaments = ensureObject(root, "tournaments");
    const profile = users[user.uid];
    const tournament = tournaments[tid];
    if (!profile) throw new Error("User profile not found");
    if (!tournament) throw new Error("Tournament not found");
    if (tournament.status && tournament.status !== "registration_open") throw new Error("Tournament registration is closed");
    const participants = ensureObject(tournament, "participants");
    if (participants[user.uid]) throw new Error("You have already joined this tournament");
    const fee = Number(tournament.entryFee || 0);
    const current = Number(tournament.currentPlayers || 0);
    const max = Number(tournament.maxPlayers || 0);
    if (!Number.isFinite(fee) || fee < 0 || !Number.isFinite(current) || !Number.isFinite(max)) throw new Error("Tournament settings are invalid");
    if (max > 0 && current >= max) throw new Error("This tournament is full");
    const deposit = Number(profile.deposit || 0);
    if (!Number.isFinite(deposit) || deposit < fee) throw new Error("Insufficient Deposit Balance. Winning Balance cannot be used for entry fee.");
    profile.deposit = deposit - fee;
    participants[user.uid] = {
      uid: user.uid,
      playerName,
      gameId,
      ign,
      whatsapp,
      joinedAt: nowDhaka(),
      joinedBy: user.uid
    };
    tournament.currentPlayers = current + 1;
    const stats = ensureObject(root, "player_stats");
    const stat = ensureObject(stats, user.uid);
    stat.tournaments = Number(stat.tournaments || 0) + 1;
    stat.username = playerName;
    const txs = ensureObject(ensureObject(root, "transactions"), user.uid);
    const txId = newKey();
    txs[txId] = {
      type: "Tournament Join",
      amount: fee,
      method: "Deposit Balance",
      status: "Success",
      date: nowDhaka(),
      tournamentId: tid
    };
    const notifs = ensureObject(ensureObject(root, "notifications"), user.uid);
    notifs[newKey()] = {
      title: "Tournament Joined",
      body: `You joined ${tournament.name || "the tournament"}. Entry fee ৳${fee} deducted from Deposit Balance.`,
      type: "tournament_joined",
      time: nowDhaka(),
      read: false
    };
    return { success: true, depositBalance: profile.deposit, message: "Successfully joined" };
  });
}

async function handleAutoDeposit(request, env, user) {
  const body = await request.json();
  const trxId = String(body.trxId || "").trim();
  if (!trxId || trxId.length > 100) throw new Error("Enter a valid Transaction ID");
  return await transactRoot(env, root => {
    const used = ensureObject(root, "Auto Pay");
    if (used[trxId]) throw new Error("Transaction ID already used");
    const api = root.XNXANIKPAY || {};
    const match = Object.values(api).find(p => p && String(p.txid || "").toLowerCase() === trxId.toLowerCase());
    if (!match) throw new Error("Invalid Transaction ID");
    const amount = money(match.amount, "payment amount");
    const profile = root.users && root.users[user.uid];
    if (!profile) throw new Error("User profile not found");
    profile.deposit = Number(profile.deposit || 0) + amount;
    used[trxId] = { amount, usedBy: user.uid, time: Date.now() };
    const txs = ensureObject(ensureObject(root, "transactions"), user.uid);
    txs[newKey()] = {
      type: "Deposit (Auto)",
      amount,
      method: String(body.method || "Payment"),
      status: "Success",
      txID: trxId,
      date: nowDhaka()
    };
    const notifs = ensureObject(ensureObject(root, "notifications"), user.uid);
    notifs[newKey()] = {
      title: "Deposit Successful",
      body: `৳${amount} added to your Deposit Balance.`,
      type: "deposit_success",
      time: nowDhaka(),
      read: false
    };
    return { success: true, amount, depositBalance: profile.deposit };
  });
}

async function handleWithdraw(request, env, user) {
  const body = await request.json();
  const amount = money(body.amount, "withdraw amount");
  if (amount < 100) throw new Error("Minimum withdrawal is ৳100");
  const mobileNumber = String(body.mobileNumber || "").trim().slice(0, 40);
  const method = String(body.method || "").trim().slice(0, 30);
  if (!mobileNumber || !method) throw new Error("Withdrawal method and number are required");
  return await transactRoot(env, root => {
    const profile = root.users && root.users[user.uid];
    if (!profile) throw new Error("User profile not found");
    const winning = Number(profile.winning || 0);
    if (winning < amount) throw new Error("Insufficient Winning Balance");
    profile.winning = winning - amount;
    const requests = ensureObject(root, "withdraw_requests");
    const requestId = newKey();
    requests[requestId] = {
      userId: user.uid,
      userName: profile.username || "Unknown",
      userEmail: user.email,
      amount,
      method,
      mobileNumber,
      status: "pending",
      timestamp: nowDhaka(),
      requestedAt: Date.now()
    };
    const txs = ensureObject(ensureObject(root, "transactions"), user.uid);
    txs[newKey()] = {
      type: "Withdraw Request",
      amount,
      method,
      number: mobileNumber,
      status: "Pending",
      date: nowDhaka(),
      requestId
    };
    return { success: true, requestId, winningBalance: profile.winning };
  });
}

async function handleSupportTicket(request, env, user) {
  const body = await request.json();
  const subject = String(body.subject || "").trim().slice(0, 120);
  const category = String(body.category || "General").trim().slice(0, 50);
  const message = String(body.message || "").trim().slice(0, 2000);
  const contact = String(body.contact || "").trim().slice(0, 60);
  const referenceId = body.referenceId ? String(body.referenceId).trim().slice(0, 100) : "";

  if (!subject || !message) throw new Error("Subject and message are required");

  return await transactRoot(env, root => {
    const profile = (root.users && root.users[user.uid]) || {};
    const tickets = ensureObject(root, "support_tickets");
    const ticketId = newKey();
    const createdAt = nowDhaka();

    tickets[ticketId] = {
      ticketId,
      userId: user.uid,
      userName: profile.username || "Unknown",
      userEmail: user.email || "",
      contact,
      category,
      subject,
      referenceId,
      status: "open",
      createdAt,
      updatedAt: createdAt,
      messages: [
        {
          sender: "user",
          senderId: user.uid,
          text: message,
          time: createdAt
        }
      ]
    };

    const userTickets = ensureObject(ensureObject(root, "user_support_tickets"), user.uid);
    userTickets[ticketId] = {
      ticketId,
      subject,
      category,
      status: "open",
      createdAt,
      updatedAt: createdAt
    };

    const notifs = ensureObject(ensureObject(root, "notifications"), user.uid);
    notifs[newKey()] = {
      title: "Support Ticket Created",
      body: `Your ticket "${subject}" (${ticketId}) has been submitted.`,
      type: "support_ticket_created",
      time: createdAt,
      read: false
    };

    return {
      success: true,
      ticketId,
      status: "open",
      message: "Support ticket submitted successfully"
    };
  });
}

async function handleMySupportTickets(env, user) {
  const token = await googleAccessToken(env);
  const snapshot = await readRoot(env, token);
  const root = snapshot.data || {};
  const tickets = root.support_tickets || {};
  const list = Object.values(tickets)
    .filter(t => t && t.userId === user.uid)
    .sort((a, b) => String(b.ticketId || "").localeCompare(String(a.ticketId || "")));
  return { success: true, tickets: list };
}

async function handleAdmin(request, env, user, action) {
  if (user.uid !== env.ADMIN_UID) throw new Error("Admin account required");
  const body = await request.json();

  if (action === "award-prize") {
    const userId = cleanKey(body.userId, "winner UID");
    const matchId = cleanKey(body.matchId, "match ID");
    const tournamentId = cleanKey(body.tournamentId, "tournament ID");
    const amount = money(body.amount, "prize amount");
    return await transactRoot(env, root => {
      const payouts = ensureObject(root, "prize_payouts");
      if (payouts[matchId]) throw new Error("Prize for this match has already been paid");
      const tournament = root.tournaments && root.tournaments[tournamentId];
      if (!tournament || !tournament.participants || !tournament.participants[userId]) throw new Error("Winner is not registered in this tournament");
      const profile = root.users && root.users[userId];
      if (!profile) throw new Error("Winner profile not found");
      profile.winning = Number(profile.winning || 0) + amount;
      if (root.match_results && root.match_results[matchId]) {
        root.match_results[matchId].status = "approved";
        root.match_results[matchId].verifiedAt = nowDhaka();
      }
      payouts[matchId] = { userId, tournamentId, amount, approvedBy: user.uid, approvedAt: Date.now() };
      const txs = ensureObject(ensureObject(root, "transactions"), userId);
      txs[newKey()] = {
        type: "Winning Prize",
        amount,
        status: "Success",
        date: nowDhaka(),
        tournamentId,
        matchId
      };
      const notifs = ensureObject(ensureObject(root, "notifications"), userId);
      notifs[newKey()] = {
        title: "Winning Prize Approved",
        body: `Your winning prize of ৳${amount} has been added to Winning Balance.`,
        type: "winning_prize",
        time: nowDhaka(),
        read: false
      };
      return { success: true, winningBalance: profile.winning };
    });
  }

  if (action === "remove-participant") {
    const uid = cleanKey(body.userId, "user UID");
    const tid = cleanKey(body.tournamentId, "tournament ID");
    return await transactRoot(env, root => {
      const t = root.tournaments && root.tournaments[tid];
      if (!t || !t.participants || !t.participants[uid]) throw new Error("Participant not found");
      delete t.participants[uid];
      t.currentPlayers = Math.max(0, Number(t.currentPlayers || 0) - 1);
      const fee = Number(t.entryFee || 0);
      const profile = root.users && root.users[uid];
      if (profile && fee > 0) {
        profile.deposit = Number(profile.deposit || 0) + fee;
        const txs = ensureObject(ensureObject(root, "transactions"), uid);
        txs[newKey()] = {
          type: "Tournament Entry Refund",
          amount: fee,
          status: "Refunded",
          date: nowDhaka(),
          tournamentId: tid
        };
      }
      return { success: true, refunded: fee };
    });
  }

  if (action === "reject-withdraw") {
    const requestId = cleanKey(body.requestId, "withdraw request ID");
    return await transactRoot(env, root => {
      const req = root.withdraw_requests && root.withdraw_requests[requestId];
      if (!req || req.status !== "pending") throw new Error("Pending withdrawal request not found");
      const profile = root.users && root.users[req.userId];
      if (!profile) throw new Error("User profile not found");
      profile.winning = Number(profile.winning || 0) + Number(req.amount || 0);
      req.status = "rejected";
      req.processedAt = nowDhaka();
      const txs = ensureObject(ensureObject(root, "transactions"), req.userId);
      txs[newKey()] = {
        type: "Withdraw Rejected (Refund)",
        amount: req.amount,
        status: "Refunded",
        date: nowDhaka(),
        requestId
      };
      return { success: true, winningBalance: profile.winning };
    });
  }

  if (action === "reply-support") {
    const ticketId = cleanKey(body.ticketId, "ticket ID");
    const reply = String(body.reply || "").trim().slice(0, 2000);
    const status = String(body.status || "answered").trim().toLowerCase();
    const allowedStatuses = ["open", "answered", "closed"];
    if (!reply) throw new Error("Reply message is required");
    if (!allowedStatuses.includes(status)) throw new Error("Invalid ticket status");

    return await transactRoot(env, root => {
      const tickets = root.support_tickets || {};
      const ticket = tickets[ticketId];
      if (!ticket) throw new Error("Support ticket not found");

      const time = nowDhaka();
      if (!Array.isArray(ticket.messages)) ticket.messages = [];
      ticket.messages.push({
        sender: "admin",
        senderId: user.uid,
        text: reply,
        time
      });
      ticket.status = status;
      ticket.updatedAt = time;

      const userTickets = ensureObject(ensureObject(root, "user_support_tickets"), ticket.userId);
      if (userTickets[ticketId]) {
        userTickets[ticketId].status = status;
        userTickets[ticketId].updatedAt = time;
      }

      const notifs = ensureObject(ensureObject(root, "notifications"), ticket.userId);
      notifs[newKey()] = {
        title: "Support Reply Received",
        body: `Admin replied to your ticket "${ticket.subject}": ${reply.slice(0, 100)}`,
        type: "support_reply",
        time,
        read: false
      };

      return { success: true, ticketId, status };
    });
  }

  throw new Error("Unknown admin action");
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return json({ ok: true, service: "Ghost Tournament BD Wallet API" });
    }
    if (url.pathname === "/") {
      return json({
        ok: true,
        service: "Ghost Tournament BD",
        status: "Worker is running"
      });
    }
    if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);

    try {
      const user = await verifyFirebaseUser(request, env);
      let result;
      if (url.pathname === "/join") result = await handleJoin(request, env, user);
      else if (url.pathname === "/deposit/auto-credit") result = await handleAutoDeposit(request, env, user);
      else if (url.pathname === "/withdraw/request") result = await handleWithdraw(request, env, user);
      else if (url.pathname === "/support/ticket") result = await handleSupportTicket(request, env, user);
      else if (url.pathname === "/support/my") result = await handleMySupportTickets(request, env, user);
      else if (url.pathname === "/admin/award-prize") result = await handleAdmin(request, env, user, "award-prize");
      else if (url.pathname === "/admin/remove-participant") result = await handleAdmin(request, env, user, "remove-participant");
      else if (url.pathname === "/admin/reject-withdraw") result = await handleAdmin(request, env, user, "reject-withdraw");
      else if (url.pathname === "/admin/reply-support") result = await handleAdmin(request, env, user, "reply-support");
      else return json({ error: "Not found" }, 404);
      return json(result);
    } catch (error) {
      const message = error && error.message ? error.message : "Request failed";
      const status = /sign in|login session|Admin account/i.test(message) ? 401 : 400;
      return json({ error: message }, status);
    }
  }
};
