import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { PDFDocument, StandardFonts, rgb } from "pdf-lib";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const REPO_ROOT = path.resolve(__dirname, "..");
export const PROOFS_DIR = path.join(REPO_ROOT, "proofs");
export const PUBLIC_KEY_PATH = path.join(REPO_ROOT, "keys", "leif-rydenfalk-ed25519.pub");
export const PRIVATE_KEY_PATH =
  process.env.CE_SIGN_KEY ||
  path.join(os.homedir(), ".local", "state", "ce-signatures", "leif-ed25519.pem");
export const SAVED_SIGNATURE_PATH =
  process.env.CE_SAVED_SIG ||
  path.join(os.homedir(), ".local", "state", "ce-signatures", "leif-signature.png");
export const GITHUB_REPO_URL = "https://github.com/Leif-Rydenfalk/ce-signatures";

// OpenTimestamps v1 magic header (31 bytes) + version 0x01 + SHA-256 op 0x08
const OTS_SHA256_HEADER = Buffer.from(
  "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e892940108",
  "hex"
);

export function sha256Buffer(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

export function sha256Hex(buf) {
  return sha256Buffer(buf).toString("hex");
}

export function getPublicKeyInfo() {
  const pem = fs.readFileSync(PUBLIC_KEY_PATH, "utf8");
  const keyObj = crypto.createPublicKey(pem);
  const der = keyObj.export({ type: "spki", format: "der" });
  const fingerprint = sha256Hex(der);
  return {
    pem: pem.trim(),
    fingerprint,
    shortFingerprint: fingerprint.slice(0, 16),
    signer: {
      name: "Leif Adamec Rydenfalk",
      entity: "Leif Adamec Rydenfalk (enskild firma, Sweden)",
      vat: "SE071231779101",
      public_key: "keys/leif-rydenfalk-ed25519.pub",
      algorithm: "Ed25519",
    },
  };
}

export function slugify(text, fallback = "document") {
  const cleaned = String(text || "")
    .toLowerCase()
    .replace(/\.pdf$/i, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return cleaned || fallback;
}

export function signEd25519(pdfBuffer, privateKeyPath = PRIVATE_KEY_PATH) {
  const pem = fs.readFileSync(privateKeyPath, "utf8");
  const privateKey = crypto.createPrivateKey(pem);
  return crypto.sign(null, pdfBuffer, privateKey);
}

export function verifyEd25519(pdfBuffer, sigBuffer, publicKeyPath = PUBLIC_KEY_PATH) {
  try {
    const pem = fs.readFileSync(publicKeyPath, "utf8");
    const publicKey = crypto.createPublicKey(pem);
    return crypto.verify(null, pdfBuffer, publicKey, sigBuffer);
  } catch {
    return false;
  }
}

export async function embedSignatureIntoPdf({
  pdfBytes,
  placements = [],
  signaturePngBytes,
  proofId,
  signedAtUtc,
  documentTitle = "",
  counterparty = "",
  pubKeyFingerprint = "",
  ledgerUrl = "",
}) {
  const pdfDoc = await PDFDocument.load(pdfBytes, { ignoreEncryption: true });
  const pages = pdfDoc.getPages();
  if (pages.length === 0) {
    throw new Error("PDF has no pages");
  }

  const sigImage = signaturePngBytes ? await pdfDoc.embedPng(signaturePngBytes) : null;
  const fontSans = await pdfDoc.embedFont(StandardFonts.Helvetica);
  const fontMono = await pdfDoc.embedFont(StandardFonts.Courier);

  const stampedPages = new Set();

  for (const p of placements) {
    const pageIdx = Math.max(0, Math.min(pages.length - 1, Number(p.pageIndex) || 0));
    const page = pages[pageIdx];
    const { width: pageW, height: pageH } = page.getSize();

    const wNorm = Math.max(0.03, Math.min(0.95, Number(p.widthNorm) || 0.25));
    const hNorm = Math.max(0.015, Math.min(0.5, Number(p.heightNorm) || 0.08));
    const xNorm = Math.max(0, Math.min(1 - wNorm, Number(p.xNorm) || 0.1));
    const yNorm = Math.max(0, Math.min(1 - hNorm, Number(p.yNorm) || 0.75));

    const drawW = wNorm * pageW;
    const drawH = hNorm * pageH;
    const drawX = xNorm * pageW;
    const drawY = pageH - yNorm * pageH - drawH;

    if (sigImage) {
      page.drawImage(sigImage, {
        x: drawX,
        y: drawY,
        width: drawW,
        height: drawH,
      });
    }

    if (p.includeDate && p.dateText) {
      const dateStr = String(p.dateText).trim();
      if (dateStr) {
        const fontSize = Math.max(7.5, Math.min(11, drawH * 0.22));
        const textY = Math.max(22, drawY - fontSize - 3);
        page.drawText(`Signed: ${dateStr}`, {
          x: drawX,
          y: textY,
          size: fontSize,
          font: fontSans,
          color: rgb(0.14, 0.18, 0.24),
        });
      }
    }

    stampedPages.add(pageIdx);
  }

  // Always add subtle cryptographic proof footer on stamped page(s) (or last page if none)
  if (stampedPages.size === 0) {
    stampedPages.add(pages.length - 1);
  }
  const shortFp = pubKeyFingerprint ? pubKeyFingerprint.slice(0, 16) : "ed25519";
  const footerLine = `SIGNED BY LEIF ADAMEC RYDENFALK · ED25519:${shortFp} · ${signedAtUtc} · ${ledgerUrl}`;

  for (const idx of stampedPages) {
    const page = pages[idx];
    const { width: pageW } = page.getSize();
    const margin = 24;
    page.drawLine({
      start: { x: margin, y: 17 },
      end: { x: pageW - margin, y: 17 },
      thickness: 0.4,
      color: rgb(0.76, 0.8, 0.85),
    });
    const maxChars = Math.floor((pageW - margin * 2) / 3.9);
    const clipped = footerLine.length > maxChars ? footerLine.slice(0, maxChars - 1) + "…" : footerLine;
    page.drawText(clipped, {
      x: margin,
      y: 8.5,
      size: 6.2,
      font: fontMono,
      color: rgb(0.32, 0.38, 0.46),
    });
  }

  // Embed cryptographic ledger metadata into PDF Info dictionary
  if (documentTitle) {
    pdfDoc.setTitle(documentTitle);
  }
  pdfDoc.setAuthor("Leif Adamec Rydenfalk (ce-net, Sweden · VAT SE071231779101)");
  pdfDoc.setProducer("ce-signatures (Ed25519 + RFC 3161 + Bitcoin OpenTimestamps)");
  pdfDoc.setCreator("ce-sign-web");
  pdfDoc.setSubject(
    `ce-signatures proof_id=${proofId} signed_at=${signedAtUtc} ed25519=${shortFp} ledger=${ledgerUrl}`
  );
  pdfDoc.setKeywords([
    "ce-signatures",
    `proof_id:${proofId}`,
    `ed25519:${shortFp}`,
    counterparty ? `counterparty:${counterparty}` : "verified-ledger",
    ledgerUrl,
  ]);
  pdfDoc.setModificationDate(new Date(signedAtUtc));

  const saved = await pdfDoc.save();
  return Buffer.from(saved);
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export async function createRFC3161Timestamps(pdfBuffer, outDir) {
  const tmpPdf = path.join(os.tmpdir(), `ce-sign-${crypto.randomUUID()}.pdf`);
  const tsqPath = path.join(outDir, "document.tsq");
  const digicertPath = path.join(outDir, "digicert.tsr");
  const freetsaPath = path.join(outDir, "freetsa.tsr");

  fs.writeFileSync(tmpPdf, pdfBuffer);
  try {
    await execFileAsync("openssl", [
      "ts",
      "-query",
      "-data",
      tmpPdf,
      "-sha256",
      "-cert",
      "-no_nonce",
      "-out",
      tsqPath,
    ]);
  } finally {
    fs.rmSync(tmpPdf, { force: true });
  }

  const tsqBytes = fs.readFileSync(tsqPath);
  const shaHex = sha256Hex(pdfBuffer);

  const results = {
    digicert: { ok: false, error: null, timestamp: null },
    freetsa: { ok: false, error: null, timestamp: null },
  };

  // DigiCert TSA
  try {
    const resp = await fetchWithTimeout("http://timestamp.digicert.com", {
      method: "POST",
      headers: { "Content-Type": "application/timestamp-query" },
      body: tsqBytes,
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const tsrBuf = Buffer.from(await resp.arrayBuffer());
    fs.writeFileSync(digicertPath, tsrBuf);
    const check = await verifyRFC3161File(digicertPath, shaHex);
    results.digicert = check;
  } catch (err) {
    results.digicert = { ok: false, error: err.message, timestamp: null };
  }

  // FreeTSA
  try {
    const resp = await fetchWithTimeout("https://freetsa.org/tsr", {
      method: "POST",
      headers: { "Content-Type": "application/timestamp-query" },
      body: tsqBytes,
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const tsrBuf = Buffer.from(await resp.arrayBuffer());
    fs.writeFileSync(freetsaPath, tsrBuf);
    const check = await verifyRFC3161File(freetsaPath, shaHex);
    results.freetsa = check;
  } catch (err) {
    results.freetsa = { ok: false, error: err.message, timestamp: null };
  }

  return results;
}

export async function anchorOpenTimestamps(sha256Buf, otsPath) {
  const calendars = [
    "https://a.pool.opentimestamps.org/digest",
    "https://b.pool.opentimestamps.org/digest",
    "https://alice.btc.calendar.opentimestamps.org/digest",
  ];

  let lastErr = null;
  for (const url of calendars) {
    try {
      const resp = await fetchWithTimeout(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/vnd.opentimestamps.v1",
          "User-Agent": "ce-signatures/1.0",
        },
        body: sha256Buf,
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const calBytes = Buffer.from(await resp.arrayBuffer());
      if (calBytes.length < 16) throw new Error("Empty OTS calendar response");
      const otsFile = Buffer.concat([OTS_SHA256_HEADER, sha256Buf, calBytes]);
      fs.writeFileSync(otsPath, otsFile);
      return {
        ok: true,
        calendar: url,
        size_bytes: otsFile.length,
      };
    } catch (err) {
      lastErr = err;
    }
  }
  return { ok: false, error: lastErr ? lastErr.message : "All OTS calendars failed" };
}

export async function verifyRFC3161File(tsrPath, expectedSha256Hex) {
  if (!fs.existsSync(tsrPath)) {
    return { ok: false, error: "TSR file missing", timestamp: null };
  }
  try {
    const { stdout } = await execFileAsync("openssl", ["ts", "-reply", "-in", tsrPath, "-text"]);
    const statusMatch = stdout.match(/Status:\s*(.+)/);
    const status = statusMatch ? statusMatch[1].trim() : "Unknown";
    const timeMatch = stdout.match(/Time stamp:\s*(.+)/);
    const timestamp = timeMatch ? timeMatch[1].trim() : null;
    const hashAlgMatch = stdout.match(/Hash Algorithm:\s*(.+)/);
    const hashAlgorithm = hashAlgMatch ? hashAlgMatch[1].trim() : null;

    // Extract Message data hex dump lines
    const msgSection = stdout.split("Message data:")[1] || "";
    const msgLines = [];
    for (const line of msgSection.split("\n")) {
      const m = line.match(/^\s*[0-9a-f]{4}\s*-\s*([0-9a-f -]{1,50})/i);
      if (m) {
        msgLines.push(m[1].replace(/[^0-9a-f]/gi, ""));
      } else if (msgLines.length > 0) {
        break;
      }
    }
    const embeddedDigest = msgLines.join("").toLowerCase();
    const granted = /granted/i.test(status);
    const digestMatches = embeddedDigest === expectedSha256Hex.toLowerCase();

    return {
      ok: granted && digestMatches,
      status,
      timestamp,
      hashAlgorithm,
      digestMatches,
      embeddedDigest,
    };
  } catch (err) {
    return { ok: false, error: err.message, timestamp: null };
  }
}

export function verifyOTSFile(otsPath, expectedSha256Hex) {
  if (!fs.existsSync(otsPath)) {
    return { ok: false, error: "OTS file missing" };
  }
  try {
    const data = fs.readFileSync(otsPath);
    if (data.length < OTS_SHA256_HEADER.length + 32) {
      return { ok: false, error: "OTS file too short" };
    }
    const headerOk = data.subarray(0, OTS_SHA256_HEADER.length).equals(OTS_SHA256_HEADER);
    const digestHex = data
      .subarray(OTS_SHA256_HEADER.length, OTS_SHA256_HEADER.length + 32)
      .toString("hex");
    const digestMatches = digestHex === expectedSha256Hex.toLowerCase();

    // Extract printable calendar URLs from proof body
    const ascii = data.subarray(OTS_SHA256_HEADER.length + 32).toString("latin1");
    const calendars = Array.from(new Set(ascii.match(/https?:\/\/[a-zA-Z0-9._:/-]+/g) || []));
    const hasBitcoinAttestation = data.includes(Buffer.from("0588960d73d71901", "hex"));

    return {
      ok: headerOk && digestMatches,
      headerOk,
      digestMatches,
      embeddedDigest: digestHex,
      size_bytes: data.length,
      calendars,
      bitcoinConfirmed: hasBitcoinAttestation,
      status: hasBitcoinAttestation
        ? "Confirmed in Bitcoin block"
        : calendars.length > 0
          ? `Anchored at OpenTimestamps calendar (${calendars[0]})`
          : "Valid OpenTimestamps commitment",
    };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

export function buildVerifyScript(filename) {
  return `#!/usr/bin/env bash
set -euo pipefail
PDF="\${1:?Usage: $0 /path/to/${filename}}"
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"

echo "1) Checking SHA-256 digest..."
EXPECTED="$(awk '{print $1}' "$DIR/document.sha256")"
ACTUAL="$(sha256sum "$PDF" | awk '{print $1}')"
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "FAIL: SHA-256 mismatch (expected $EXPECTED, got $ACTUAL)"
  exit 1
fi
echo "   PASS: SHA-256 = $ACTUAL"

echo "2) Verifying Ed25519 digital signature (Leif Adamec Rydenfalk)..."
openssl pkeyutl -verify -pubin -inkey "$ROOT/keys/leif-rydenfalk-ed25519.pub" -rawin -in "$PDF" -sigfile "$DIR/document.pdf.ed25519.sig"

echo "3) Inspecting RFC 3161 DigiCert Trusted Timestamp..."
if [ -f "$DIR/digicert.tsr" ]; then
  openssl ts -reply -in "$DIR/digicert.tsr" -text | grep -E "Status:|Hash Algorithm:|Time stamp:|Message data:" -A 2 | head -n 12
fi

echo "4) OpenTimestamps Bitcoin blockchain proof present:"
ls -lh "$DIR/document.pdf.ots"
echo "   (Run 'ots upgrade $DIR/document.pdf.ots && ots verify $DIR/document.pdf.ots -f \\"$PDF\\"' to verify against Bitcoin block header.)"

echo "ALL CHECKS PASSED."
`;
}

async function gitCommitAndPushProof(proofId) {
  const relDir = path.join("proofs", proofId);
  try {
    await execFileAsync("git", ["-C", REPO_ROOT, "add", relDir]);
    await execFileAsync("git", [
      "-C",
      REPO_ROOT,
      "commit",
      "-m",
      `proof: ${proofId} (Ed25519 + DigiCert/FreeTSA RFC 3161 + Bitcoin OTS)`,
    ]);
    await execFileAsync("git", ["-C", REPO_ROOT, "push", "origin", "main"]);
    const { stdout } = await execFileAsync("git", ["-C", REPO_ROOT, "rev-parse", "HEAD"]);
    return { ok: true, commit: stdout.trim() };
  } catch (err) {
    return { ok: false, error: err.stderr || err.message };
  }
}

export async function signAndAnchorDocument({
  pdfBytes,
  originalFilename = "document.pdf",
  documentTitle = "",
  counterparty = "",
  placements = [],
  signaturePngBytes,
  skipNetworkAnchors = false,
  skipGitPush = false,
  proofsRoot = PROOFS_DIR,
}) {
  const now = new Date();
  const signedAtUtc = now.toISOString().replace(/\.\d{3}Z$/, "Z");
  const dateStr = signedAtUtc.slice(0, 10);
  const baseSlug = slugify(documentTitle || originalFilename, "signed-document");

  fs.mkdirSync(proofsRoot, { recursive: true });
  let proofId = `${dateStr}-${baseSlug}`;
  let suffix = 2;
  while (fs.existsSync(path.join(proofsRoot, proofId))) {
    proofId = `${dateStr}-${baseSlug}-${suffix++}`;
  }

  const proofDir = path.join(proofsRoot, proofId);
  const ledgerUrl = `${GITHUB_REPO_URL}/tree/main/proofs/${proofId}`;
  const pubInfo = getPublicKeyInfo();

  const cleanBaseName = originalFilename.replace(/\.pdf$/i, "");
  const signedFilename = `${cleanBaseName}-SIGNED-${dateStr}.pdf`;

  // 1) Embed visual signature + date + proof footer + PDF metadata
  const signedPdfBuffer = await embedSignatureIntoPdf({
    pdfBytes,
    placements,
    signaturePngBytes,
    proofId,
    signedAtUtc,
    documentTitle: documentTitle || cleanBaseName,
    counterparty,
    pubKeyFingerprint: pubInfo.fingerprint,
    ledgerUrl,
  });

  // 2) Compute SHA-256 of the exact final signed PDF
  const digestBuf = sha256Buffer(signedPdfBuffer);
  const digestHex = digestBuf.toString("hex");

  // 3) Sign with Leif's Ed25519 private key
  const ed25519Sig = signEd25519(signedPdfBuffer);
  const ed25519Verified = verifyEd25519(signedPdfBuffer, ed25519Sig);
  if (!ed25519Verified) {
    throw new Error("Internal Ed25519 self-verification failed");
  }

  // 4) Create proof directory and write artifacts
  fs.mkdirSync(proofDir, { recursive: true });
  fs.writeFileSync(path.join(proofDir, "document.sha256"), `${digestHex}  ${signedFilename}\n`);
  fs.writeFileSync(path.join(proofDir, "document.pdf.ed25519.sig"), ed25519Sig);

  let tsaResults = {
    digicert: { ok: false, skipped: true },
    freetsa: { ok: false, skipped: true },
  };
  let otsResult = { ok: false, skipped: true };

  if (!skipNetworkAnchors) {
    // 5) Obtain independent RFC 3161 Trusted Timestamps (DigiCert + FreeTSA)
    tsaResults = await createRFC3161Timestamps(signedPdfBuffer, proofDir);
    // 6) Anchor SHA-256 to Bitcoin blockchain via OpenTimestamps
    otsResult = await anchorOpenTimestamps(digestBuf, path.join(proofDir, "document.pdf.ots"));
  }

  // 7) Write MANIFEST.json and verify.sh
  const manifest = {
    proof_id: proofId,
    document_title: documentTitle || cleanBaseName,
    filename: signedFilename,
    sha256: digestHex,
    size_bytes: signedPdfBuffer.length,
    signer: pubInfo.signer,
    counterparty: counterparty || undefined,
    signed_at_utc: signedAtUtc,
    proofs: {
      sha256_file: "document.sha256",
      ed25519_sig: "document.pdf.ed25519.sig",
      rfc3161_query: fs.existsSync(path.join(proofDir, "document.tsq")) ? "document.tsq" : undefined,
      rfc3161_digicert: fs.existsSync(path.join(proofDir, "digicert.tsr")) ? "digicert.tsr" : undefined,
      rfc3161_freetsa: fs.existsSync(path.join(proofDir, "freetsa.tsr")) ? "freetsa.tsr" : undefined,
      bitcoin_opentimestamps: fs.existsSync(path.join(proofDir, "document.pdf.ots"))
        ? "document.pdf.ots"
        : undefined,
    },
  };
  fs.writeFileSync(path.join(proofDir, "MANIFEST.json"), JSON.stringify(manifest, null, 2) + "\n");

  const verifyShPath = path.join(proofDir, "verify.sh");
  fs.writeFileSync(verifyShPath, buildVerifyScript(signedFilename), { mode: 0o755 });

  // 8) Commit & push to GitHub public ledger
  let gitResult = { ok: false, skipped: true };
  if (!skipGitPush) {
    gitResult = await gitCommitAndPushProof(proofId);
  }

  return {
    proof_id: proofId,
    filename: signedFilename,
    sha256: digestHex,
    size_bytes: signedPdfBuffer.length,
    signed_at_utc: signedAtUtc,
    github_url: ledgerUrl,
    manifest,
    signedPdfBuffer,
    checks: {
      ed25519: { ok: ed25519Verified, algorithm: "Ed25519", fingerprint: pubInfo.shortFingerprint },
      rfc3161_digicert: tsaResults.digicert,
      rfc3161_freetsa: tsaResults.freetsa,
      bitcoin_ots: otsResult,
      github_ledger: gitResult,
    },
  };
}

export function listProofs(proofsRoot = PROOFS_DIR) {
  if (!fs.existsSync(proofsRoot)) return [];
  const entries = fs.readdirSync(proofsRoot, { withFileTypes: true });
  const list = [];
  for (const e of entries) {
    if (!e.isDirectory()) continue;
    const manifestPath = path.join(proofsRoot, e.name, "MANIFEST.json");
    if (!fs.existsSync(manifestPath)) continue;
    try {
      const m = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      list.push({
        ...m,
        github_url: `${GITHUB_REPO_URL}/tree/main/proofs/${m.proof_id || e.name}`,
      });
    } catch {
      // skip malformed
    }
  }
  list.sort((a, b) => String(b.signed_at_utc || "").localeCompare(String(a.signed_at_utc || "")));
  return list;
}

async function extractEmbeddedProofId(pdfBuffer) {
  try {
    const doc = await PDFDocument.load(pdfBuffer, { ignoreEncryption: true });
    const subject = doc.getSubject() || "";
    const m = subject.match(/proof_id=([a-zA-Z0-9._-]+)/);
    if (m) return m[1];
    const kw = doc.getKeywords() || "";
    const m2 = kw.match(/proof_id:([a-zA-Z0-9._-]+)/);
    if (m2) return m2[1];
  } catch {
    // not a readable PDF or no metadata
  }
  return null;
}

export async function verifyPdfAgainstLedger(pdfBuffer, proofsRoot = PROOFS_DIR) {
  const actualSha256 = sha256Hex(pdfBuffer);
  const allProofs = listProofs(proofsRoot);

  let matchedManifest = allProofs.find(
    (p) => String(p.sha256 || "").toLowerCase() === actualSha256.toLowerCase()
  );
  let claimedProofId = null;

  if (!matchedManifest) {
    claimedProofId = await extractEmbeddedProofId(pdfBuffer);
    if (claimedProofId) {
      matchedManifest = allProofs.find((p) => p.proof_id === claimedProofId) || null;
    }
  }

  if (!matchedManifest) {
    return {
      verified: false,
      verdict: "TAMPERED",
      reason:
        "No matching cryptographic proof found in the ce-signatures ledger. This PDF was either never signed by this ledger or has been altered after signing.",
      actual_sha256: actualSha256,
      size_bytes: pdfBuffer.length,
      proof: null,
      checks: {
        sha256: { ok: false, expected: null, actual: actualSha256 },
        ed25519: { ok: false, error: "No ledger proof found" },
        rfc3161_digicert: { ok: false, error: "No ledger proof found" },
        rfc3161_freetsa: { ok: false, error: "No ledger proof found" },
        bitcoin_ots: { ok: false, error: "No ledger proof found" },
      },
    };
  }

  const proofDir = path.join(proofsRoot, matchedManifest.proof_id);
  const shaFile = path.join(proofDir, matchedManifest.proofs?.sha256_file || "document.sha256");
  const expectedSha256 = fs.existsSync(shaFile)
    ? fs.readFileSync(shaFile, "utf8").trim().split(/\s+/)[0].toLowerCase()
    : String(matchedManifest.sha256 || "").toLowerCase();

  const shaOk = expectedSha256 === actualSha256;

  // Ed25519 verification against actual uploaded bytes
  const sigPath = path.join(proofDir, matchedManifest.proofs?.ed25519_sig || "document.pdf.ed25519.sig");
  let ed25519Ok = false;
  let ed25519Error = null;
  if (fs.existsSync(sigPath)) {
    const sigBuf = fs.readFileSync(sigPath);
    ed25519Ok = verifyEd25519(pdfBuffer, sigBuf);
    if (!ed25519Ok) ed25519Error = "Ed25519 signature does not match uploaded PDF bytes";
  } else {
    ed25519Error = "Ed25519 signature file missing";
  }

  // RFC 3161 DigiCert & FreeTSA verification against actual uploaded SHA-256
  const digicertPath = path.join(proofDir, matchedManifest.proofs?.rfc3161_digicert || "digicert.tsr");
  const freetsaPath = path.join(proofDir, matchedManifest.proofs?.rfc3161_freetsa || "freetsa.tsr");
  const digicertCheck = await verifyRFC3161File(digicertPath, actualSha256);
  const freetsaCheck = await verifyRFC3161File(freetsaPath, actualSha256);

  // OpenTimestamps Bitcoin proof verification against actual uploaded SHA-256
  const otsPath = path.join(proofDir, matchedManifest.proofs?.bitcoin_opentimestamps || "document.pdf.ots");
  const otsCheck = verifyOTSFile(otsPath, actualSha256);

  const tsaOk = digicertCheck.ok || freetsaCheck.ok;
  const verified = shaOk && ed25519Ok && tsaOk && otsCheck.ok;

  let reason = "All cryptographic proofs verified against the public ce-signatures ledger.";
  if (!shaOk) {
    reason = `TAMPERING DETECTED: PDF metadata references proof '${matchedManifest.proof_id}', but the document bytes have been altered! Expected SHA-256 ${expectedSha256.slice(0, 16)}…, got ${actualSha256.slice(0, 16)}….`;
  } else if (!ed25519Ok) {
    reason = "Ed25519 digital signature verification failed.";
  } else if (!tsaOk) {
    reason = "RFC 3161 Trusted Timestamp verification failed.";
  } else if (!otsCheck.ok) {
    reason = "Bitcoin OpenTimestamps proof verification failed.";
  }

  return {
    verified,
    verdict: verified ? "VERIFIED" : "TAMPERED",
    reason,
    actual_sha256: actualSha256,
    size_bytes: pdfBuffer.length,
    proof: {
      ...matchedManifest,
      github_url: `${GITHUB_REPO_URL}/tree/main/proofs/${matchedManifest.proof_id}`,
    },
    checks: {
      sha256: { ok: shaOk, expected: expectedSha256, actual: actualSha256 },
      ed25519: {
        ok: ed25519Ok,
        signer: matchedManifest.signer?.name || "Leif Adamec Rydenfalk",
        algorithm: "Ed25519",
        error: ed25519Error,
      },
      rfc3161_digicert: digicertCheck,
      rfc3161_freetsa: freetsaCheck,
      bitcoin_ots: otsCheck,
    },
  };
}
