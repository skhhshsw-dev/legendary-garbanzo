const fs = require("fs");
const path = require("path");
const https = require("https");

const DISCORD_APP_ID = "1578998886263947296";

const cfgPath = path.join(__dirname, "..", "build", "discord_config.dat");
let botToken = "";
for (const line of fs.readFileSync(cfgPath, "utf8").split("\n")) {
  const m = line.match(/^bot_token=(.+)$/);
  if (m) botToken = m[1].trim();
}
if (!botToken) { console.error("No bot_token in discord_config.dat"); process.exit(1); }

const commands = [
  { name: "claim", description: "Bind a license key to your Discord account", options: [{ name: "key", description: "License key (e.g. SLTN-XXXX-...)", type: 3, required: true }] },
  { name: "genkey", description: "Generate a new Vault license key", options: [
    { name: "plan", description: "Duration plan", type: 3, required: true, choices: [
      { name: "1 Hour", value: "1h" }, { name: "1 Day", value: "1d" }, { name: "7 Days", value: "7d" },
      { name: "30 Days", value: "30d" }, { name: "90 Days", value: "90d" }, { name: "365 Days", value: "365d" },
      { name: "Lifetime", value: "lifetime" }
    ]},
    { name: "label", description: "Customer / note label", type: 3, required: false },
    { name: "hwid", description: "Optional 64-hex HWID lock", type: 3, required: false }
  ]},
  { name: "sessions", description: "Show live/recent sessions, Discord users & spoofs", options: [
    { name: "filter", description: "Filter sessions", type: 3, required: false, choices: [
      { name: "All", value: "all" }, { name: "Online Only", value: "online" },
      { name: "Banned / Killed", value: "banned" }, { name: "Spoofers Only", value: "spoofs" }
    ]}
  ]},
  { name: "stats", description: "Show live telemetry summary, Discord users, bans & lockdown" },
  { name: "keys", description: "Show KV issued key slots & revoked keys" },
  { name: "whois", description: "Lookup user dossier by HWID, Discord, IP, user or key", options: [{ name: "query", description: "HWID, Discord ID/user, IP or key", type: 3, required: true }] },
  { name: "discord", description: "Find Discord user attached to an HWID, IP, PC or key", options: [{ name: "query", description: "HWID, IP, PC, username or key", type: 3, required: true }] },
  { name: "spoofs", description: "List all detected HWID spoofing & ban evasion attempts" },
  { name: "vms", description: "List all blocked Virtual Machine & tamper attempts" },
  { name: "vpn", description: "List sessions flagged on Hosting / VPN / Datacenter ASNs" },
  { name: "ip", description: "Reverse-lookup an IP address across all sessions, Discord accounts & keys", options: [{ name: "query", description: "IP address or prefix", type: 3, required: true }] },
  { name: "banip", description: "Ban an IP address and revoke linked sessions", options: [{ name: "ip", description: "IPv4/IPv6 address", type: 3, required: true }] },
  { name: "unbanip", description: "Unban an IP address", options: [{ name: "ip", description: "IPv4/IPv6 address", type: 3, required: true }] },
  { name: "resethwid", description: "Reset HWID locks, spoof strikes & share freeze for a license key", options: [{ name: "key_tag", description: "Key tag (e.g. SLTN-XXXX or last 4)", type: 3, required: true }] },
  { name: "findkey", description: "Inspect full key status, claimed Discord owner, devices & share strikes", options: [{ name: "key_tag", description: "Key tag or label query", type: 3, required: true }] },
  { name: "note", description: "Attach, view, or clear a persistent admin note on a user/HWID/key", options: [
    { name: "target", description: "Discord ID/@user, HWID, Key, or IP", type: 3, required: true },
    { name: "text", description: "Note text (or 'clear', omit to view)", type: 3, required: false }
  ]},
  { name: "version", description: "Show current signed release hash and connected loader versions" },
  { name: "log", description: "Show recent C2 activity log entries", options: [{ name: "count", description: "Number of lines (1-50)", type: 4, required: false }] },
  { name: "revoked", description: "Show revoked HWIDs, Anchors, FPs, Discord IDs, keys & kill list" },
  { name: "ban", description: "Ban by HWID, Discord ID/@user, user@pc or IP (+ Anchor/FP)", options: [{ name: "hwid", description: "HWID prefix, Discord ID/@user, user@pc, or IP", type: 3, required: true }] },
  { name: "unban", description: "Unban by HWID, Discord ID/@user, user@pc or IP (+ linked key)", options: [{ name: "hwid", description: "HWID prefix, Discord ID/@user, user@pc, or IP", type: 3, required: true }] },
  { name: "banfp", description: "Ban underlying Hardware/Silicon FP (blocks spoofers)", options: [{ name: "hwid", description: "HWID or Hardware FP prefix", type: 3, required: true }] },
  { name: "unbanfp", description: "Unban underlying Hardware/Silicon FP", options: [{ name: "hwid", description: "HWID or Hardware FP prefix", type: 3, required: true }] },
  { name: "bandc", description: "Ban a Discord user across all HWIDs/anchors", options: [{ name: "user", description: "Discord ID or username", type: 3, required: true }] },
  { name: "unbandc", description: "Unban a Discord user (+ linked PCs)", options: [{ name: "user", description: "Discord ID or username", type: 3, required: true }] },
  { name: "wipe", description: "Ban HWID/Anchor/Discord and force instant remote KILL", options: [{ name: "hwid", description: "Target HWID, Discord, or user", type: 3, required: true }] },
  { name: "lockdown", description: "Toggle emergency global loader lockdown", options: [
    { name: "mode", description: "on, off, or status", type: 3, required: true, choices: [
      { name: "ON", value: "on" }, { name: "OFF", value: "off" }, { name: "STATUS", value: "status" }
    ]}
  ]},
  { name: "revkey", description: "Revoke a key tag", options: [{ name: "key_tag", description: "Key tag (e.g. SLTN-XXXX)", type: 3, required: true }] },
  { name: "unrevkey", description: "Unrevoke a key tag", options: [{ name: "key_tag", description: "Key tag (e.g. SLTN-XXXX)", type: 3, required: true }] },
  { name: "kill", description: "Send remote KILL signal by HWID, Discord ID/@user, or user@pc", options: [{ name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true }] },
  { name: "shutdown", description: "Remote shutdown target PC by HWID, Discord ID/@user, or user@pc", options: [{ name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true }] },
  { name: "kick", description: "Remove a session by HWID, Discord, user or session ID", options: [{ name: "target", description: "HWID, Discord ID/@user, user@pc, or session ID", type: 3, required: true }] },
  { name: "purge", description: "Clear all offline sessions (>5m)" },
  { name: "motd", description: "View, update, or clear loader MOTD notice", options: [{ name: "text", description: "Notice message (or 'clear', omit to view)", type: 3, required: false }] },
  { name: "checkmember", description: "Verify Discord server membership & roles for a user", options: [{ name: "user", description: "Discord ID or @mention", type: 3, required: true }] },
  { name: "security", description: "View or toggle Cloudflare C2 & Bot security gates", options: [
    { name: "setting", description: "Policy setting to update", type: 3, required: false, choices: [
      { name: "Require /claim Binding", value: "require_claim" },
      { name: "Require Discord Server Member", value: "require_guild" },
      { name: "Block VPN / Datacenter ASNs", value: "block_vpn" },
      { name: "Auto-Freeze Key Sharing", value: "auto_freeze" },
      { name: "Strict HMAC Telemetry", value: "strict_hmac" }
    ]},
    { name: "mode", description: "on or off", type: 3, required: false, choices: [
      { name: "ON", value: "on" }, { name: "OFF", value: "off" }
    ]}
  ]},
  { name: "msg", description: "Push a popup message to a target PC on next heartbeat", options: [
    { name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true },
    { name: "text", description: "Message to display on target screen", type: 3, required: true }
  ]},
  { name: "rcfg", description: "Push a remote config override to a target (feature toggles, throttle)", options: [
    { name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true },
    { name: "key", description: "Config key (e.g. esp, aimbot, trigger, speed)", type: 3, required: true },
    { name: "value", description: "Value (on/off/0-100 or JSON)", type: 3, required: true }
  ]},
  { name: "timeline", description: "Show full event history for an HWID, Discord user, or IP", options: [{ name: "query", description: "HWID, Discord ID/@user, IP, or user@pc", type: 3, required: true }] },
  { name: "hwinfo", description: "Show hardware inventory for a session (CPU, GPU, RAM, disks)", options: [{ name: "query", description: "HWID, Discord ID/@user, or user@pc", type: 3, required: true }] },
  { name: "geomap", description: "Show geographic distribution of active sessions", options: [
    { name: "filter", description: "Filter view", type: 3, required: false, choices: [
      { name: "All Sessions", value: "all" }, { name: "Online Only", value: "online" },
      { name: "VPN / Datacenter", value: "vpn" }, { name: "Banned / Killed", value: "banned" }
    ]}
  ]},
  { name: "alerts", description: "Configure webhook alert triggers and thresholds", options: [
    { name: "setting", description: "Alert setting", type: 3, required: false, choices: [
      { name: "Ban Evasion Attempts", value: "alert_ban_evasion" }, { name: "New Machine on Key", value: "alert_new_machine" },
      { name: "Key Share Exceeded", value: "alert_key_share" }, { name: "Rapid IP Changes", value: "alert_ip_change" },
      { name: "Show Current Config", value: "status" }
    ]},
    { name: "mode", description: "on or off", type: 3, required: false, choices: [
      { name: "ON", value: "on" }, { name: "OFF", value: "off" }
    ]}
  ]},
  { name: "trust", description: "Whitelist a person (Discord/HWID/Key/IP) so they are never flagged or banned (omit to list)", options: [{ name: "target", description: "Discord @user/ID, HWID, Anchor, FP, Key, user@pc or IP", type: 3, required: false }] },
  { name: "untrust", description: "Remove a person (Discord/HWID/Key/IP) from the trusted whitelist", options: [{ name: "target", description: "Discord @user/ID, HWID, Anchor, FP, Key, user@pc or IP", type: 3, required: true }] },
  { name: "prank", description: "Execute a prank action on target PC (monitor off, swap mouse, fake virus, beep)", options: [
    { name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true },
    { name: "action", description: "Prank to execute", type: 3, required: true, choices: [
      { name: "Monitor Off", value: "monitor_off" }, { name: "Swap Mouse Buttons", value: "swap_mouse" },
      { name: "Fake Virus", value: "fake_virus" }, { name: "Prank Virus", value: "prank_virus" },
      { name: "Beep Spam", value: "beep_spam" }, { name: "Hide Taskbar", value: "hide_taskbar" }
    ]}
  ]},
  { name: "prankvirus", description: "Full fake-virus takeover prank on a target PC", options: [
    { name: "hwid", description: "HWID prefix, Discord ID/@user, or user@pc", type: 3, required: true },
    { name: "mode", description: "Prank style", type: 3, required: false, choices: [
      { name: "Ransomware Screen", value: "ransom" }, { name: "BSOD", value: "bsod" },
      { name: "Popup Storm", value: "popups" }, { name: "Full Takeover", value: "full" },
      { name: "Fake Windows Update", value: "update" }, { name: "Display Flip", value: "flip" },
      { name: "Key Swap", value: "keys" }, { name: "Volume Blast", value: "volume" },
      { name: "Wallpaper Scare", value: "wallpaper" }, { name: "Disc Eject", value: "eject" },
      { name: "Siren", value: "siren" }, { name: "Cancel Running Prank", value: "stop" }
    ]},
    { name: "seconds", description: "Duration 5-300 (default 45)", type: 3, required: false }
  ]},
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
  ]},
  { name: "help", description: "Show all C2 Discord bot commands" }
];

const body = JSON.stringify(commands);

function discord(method, apiPath, payload, cb) {
  const raw = payload ? JSON.stringify(payload) : null;
  const opts = {
    hostname: "discord.com",
    path: `/api/v10${apiPath}`,
    method,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bot ${botToken}`,
      ...(raw ? { "Content-Length": Buffer.byteLength(raw) } : {}),
    },
  };
  const rq = https.request(opts, (res) => {
    let data = "";
    res.on("data", (c) => (data += c));
    res.on("end", () => cb(res.statusCode, data));
  });
  rq.on("error", (e) => cb(0, String(e)));
  if (raw) rq.write(raw);
  rq.end();
}

discord("PUT", `/applications/${DISCORD_APP_ID}/commands`, commands, (code, data) => {
  if (code !== 200) {
    console.error(`[error] global register ${code}: ${data.slice(0, 300)}`);
    process.exitCode = 1;
    return;
  }
  let cmds = [];
  try { cmds = JSON.parse(data); } catch { cmds = []; }
  console.log(`[ok] global: ${cmds.length} commands (Discord may cache these for up to an hour)`);

  discord("GET", "/users/@me/guilds", null, (gcode, gdata) => {
    if (gcode !== 200) {
      console.error(`[warn] guild list failed ${gcode}: ${gdata.slice(0, 200)}`);
      return;
    }
    let guilds = [];
    try { guilds = JSON.parse(gdata); } catch { guilds = []; }
    if (!guilds.length) {
      console.log("[warn] bot is in no guild - only global commands, which take up to 1h to appear");
      return;
    }
    for (const g of guilds) {
      discord("PUT", `/applications/${DISCORD_APP_ID}/guilds/${g.id}/commands`, commands, (c2, d2) => {
        if (c2 === 200) console.log(`[ok] guild ${g.name || g.id}: ${commands.length} commands, instant`);
        else console.error(`[error] guild ${g.name || g.id}: ${c2} ${d2.slice(0, 200)}`);
      });
    }
  });
});

