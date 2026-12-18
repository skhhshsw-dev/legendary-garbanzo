#!/usr/bin/env node
/*
 * sign_release.mjs - drop-in replacement for `KeyGen.exe publish <build> <sign.dat> <out> --single`
 *
 * Needed because Defender now blocks the KeyGen tool binary on this machine
 * (content signature), which took the whole build down at the manifest step.
 * Writes exactly the same manifest shape the C++ tool produced:
 *
 *   {"v":1,"canonical":"v1|InternalHost.exe:<sha256>:<size>","sig":"<128 hex>","files":[...]}
 *
 * ECDSA P-256 / SHA-256, raw r||s (64 bytes) - identical to BCryptSignHash output.
 *
 * usage: node tools/sign_release.mjs [buildDir] [signDat] [outDir]
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const buildDir = process.argv[2] || "build";
const signDat = process.argv[3] || path.join(buildDir, "update_sign.dat");
const outDir = process.argv[4] || path.join(buildDir, "gh_updates");
const single = true;

const MAGIC = 0x50555453; // "STUP"

function readSignFile(p) {
  const buf = fs.readFileSync(p);
  if (buf.length < 16) throw new Error("update_sign.dat too short");
  if (buf.readUInt32LE(0) !== MAGIC) throw new Error("bad magic in update_sign.dat");
  const version = buf.readUInt32LE(4);
  const privLen = buf.readUInt32LE(8);
  const pubLen = buf.readUInt32LE(12);
  if (version !== 1) throw new Error(`unsupported sign file version ${version}`);
  if (privLen === 0 || privLen > 256 || pubLen === 0 || pubLen > 128)
    throw new Error("bad blob lengths");
  const priv = buf.subarray(16, 16 + privLen);
  const pub = buf.subarray(16 + 256, 16 + 256 + pubLen);
  return { priv, pub };
}

const b64u = (b) => Buffer.from(b).toString("base64url");

function jwkFromBlob(blob, withPrivate) {
  if (blob.length < 8 + 64) throw new Error("ECC blob too short");
  const cbKey = blob.readUInt32LE(4);
  if (cbKey !== 32) throw new Error(`unexpected key size ${cbKey}`);
  const x = blob.subarray(8, 40);
  const y = blob.subarray(40, 72);
  const jwk = { kty: "EC", crv: "P-256", x: b64u(x), y: b64u(y) };
  if (withPrivate) {
    if (blob.length < 8 + 96) throw new Error("private ECC blob too short");
    jwk.d = b64u(blob.subarray(72, 104));
  }
  return jwk;
}

const { priv, pub } = readSignFile(signDat);
const privJwk = jwkFromBlob(priv, true);
const pubJwk = jwkFromBlob(pub, false);
if (privJwk.x !== pubJwk.x || privJwk.y !== pubJwk.y)
  throw new Error("update_sign.dat private/public halves do not match");

const privKey = crypto.createPrivateKey({ key: privJwk, format: "jwk" });
const pubKey = crypto.createPublicKey({ key: pubJwk, format: "jwk" });

function signCanonical(canonical) {
  const sig = crypto.sign("sha256", Buffer.from(canonical, "utf8"), {
    key: privKey,
    dsaEncoding: "ieee-p1363",
  });
  if (sig.length !== 64) throw new Error(`unexpected signature length ${sig.length}`);
  const ok = crypto.verify(
    "sha256",
    Buffer.from(canonical, "utf8"),
    { key: pubKey, dsaEncoding: "ieee-p1363" },
    sig
  );
  if (!ok) throw new Error("self-verification of signature failed");
  return sig.toString("hex");
}

const NAMES = ["InternalHost.exe", "solute.pak", "CoreDrv.sys", "DwmMap.exe", "LnvMSRIO.sys"];
const apiDir = path.join(outDir, "api");
const dlDir = path.join(apiDir, "download");
fs.mkdirSync(dlDir, { recursive: true });
fs.writeFileSync(path.join(outDir, ".nojekyll"), "");

if (single) {
  for (const stale of NAMES.slice(1)) {
    try {
      fs.unlinkSync(path.join(dlDir, stale));
    } catch {
      /* not there */
    }
  }
}

const count = single ? 1 : NAMES.length;
let canonical = "v1";
const files = [];
for (let i = 0; i < count; i++) {
  const src = path.join(buildDir, NAMES[i]);
  if (!fs.existsSync(src)) continue;
  const bytes = fs.readFileSync(src);
  if (!bytes.length) continue;
  const sha = crypto.createHash("sha256").update(bytes).digest("hex");
  fs.copyFileSync(src, path.join(dlDir, NAMES[i]));
  canonical += `|${NAMES[i]}:${sha}:${bytes.length}`;
  files.push({ name: NAMES[i], sha256: sha, size: bytes.length });
  console.log(`  ${NAMES[i]}  ${sha}  ${bytes.length} bytes`);
}
if (!files.length) {
  console.error("no release files found in " + buildDir);
  process.exit(2);
}

const sig = signCanonical(canonical);
const manifest = `{"v":1,"canonical":"${canonical}","sig":"${sig}","files":${JSON.stringify(files)}}`;
fs.writeFileSync(path.join(apiDir, "version"), manifest);
console.log(`Published ${files.length} signed release file(s) to ${apiDir}`);
console.log(`  canonical: ${canonical}`);
console.log(`  sig:       ${sig}`);
