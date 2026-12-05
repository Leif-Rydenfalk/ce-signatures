import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  GITHUB_REPO_URL,
  PRIVATE_KEY_PATH,
  PROOFS_DIR,
  REPO_ROOT,
  SAVED_SIGNATURE_PATH,
  getPublicKeyInfo,
  listProofs,
  signAndAnchorDocument,
  verifyPdfAgainstLedger,
} from "./crypto-ledger.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(REPO_ROOT, "public");
const PDFJS_BUILD_DIR = path.join(REPO_ROOT, "node_modules", "pdfjs-dist", "build");

const MAX_BODY_BYTES = 80 * 1024 * 1024; // 80 MB
const downloadCache = new Map(); // token -> { buffer, filename, expiresAt }

function pruneDownloads() {
  const now = Date.now();
  for (const [k, v] of downloadCache.entries()) {
    if (v.expiresAt <= now) downloadCache.delete(k);
  }
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": body.length,
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function readBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error("Payload too large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function decodeBase64Data(input) {
  if (!input || typeof input !== "string") return null;
  const idx = input.indexOf("base64,");
  const raw = idx >= 0 ? input.slice(idx + 7) : input;
  return Buffer.from(raw, "base64");
}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

function serveFile(res, filePath, cacheControl = "no-cache") {
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not Found");
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const mime = MIME_TYPES[ext] || "application/octet-stream";
  const data = fs.readFileSync(filePath);
  res.writeHead(200, {
    "Content-Type": mime,
    "Content-Length": data.length,
    "Cache-Control": cacheControl,
  });
  res.end(data);
}

export function createAppServer({ proofsRoot = PROOFS_DIR } = {}) {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
      const pathname = url.pathname;
      const method = req.method || "GET";

      // Health check
      if (method === "GET" && pathname === "/api/health") {
        const pub = getPublicKeyInfo();
        return sendJson(res, 200, {
          ok: true,
          service: "ce-sign-web",
          has_private_key: fs.existsSync(PRIVATE_KEY_PATH),
          has_saved_signature: fs.existsSync(SAVED_SIGNATURE_PATH),
          proofs_count: listProofs(proofsRoot).length,
          public_key_fingerprint: pub.shortFingerprint,
          github_repo: GITHUB_REPO_URL,
        });
      }

      // Signer & ledger info
      if (method === "GET" && pathname === "/api/info") {
        const pub = getPublicKeyInfo();
        return sendJson(res, 200, {
          signer: pub.signer,
          public_key_pem: pub.pem,
          public_key_fingerprint: pub.fingerprint,
          short_fingerprint: pub.shortFingerprint,
          has_private_key: fs.existsSync(PRIVATE_KEY_PATH),
          has_saved_signature: fs.existsSync(SAVED_SIGNATURE_PATH),
          github_repo: GITHUB_REPO_URL,
          proofs: listProofs(proofsRoot),
        });
      }

      // List proofs
      if (method === "GET" && pathname === "/api/proofs") {
        return sendJson(res, 200, { proofs: listProofs(proofsRoot) });
      }

      // Saved signature PNG
      if (method === "GET" && pathname === "/api/saved-signature") {
        if (!fs.existsSync(SAVED_SIGNATURE_PATH)) {
          return sendJson(res, 404, { error: "No saved signature found" });
        }
        return serveFile(res, SAVED_SIGNATURE_PATH, "no-store");
      }

      if (method === "POST" && pathname === "/api/saved-signature") {
        const bodyBuf = await readBody(req, 10 * 1024 * 1024);
        const payload = JSON.parse(bodyBuf.toString("utf8"));
        const pngBuf = decodeBase64Data(payload.signaturePngBase64);
        if (!pngBuf || pngBuf.length < 32 || pngBuf.readUInt32BE(0) !== 0x89504e47) {
          return sendJson(res, 400, { error: "Invalid PNG image" });
        }
        fs.mkdirSync(path.dirname(SAVED_SIGNATURE_PATH), { recursive: true, mode: 0o700 });
        fs.writeFileSync(SAVED_SIGNATURE_PATH, pngBuf, { mode: 0o600 });
        return sendJson(res, 200, { ok: true, size_bytes: pngBuf.length });
      }

      // Sign & anchor PDF
      if (method === "POST" && pathname === "/api/sign") {
        const bodyBuf = await readBody(req);
        const payload = JSON.parse(bodyBuf.toString("utf8"));
        const pdfBytes = decodeBase64Data(payload.pdfBase64);
        if (!pdfBytes || pdfBytes.length < 16) {
          return sendJson(res, 400, { error: "Missing or invalid PDF data" });
        }

        let signaturePngBytes = null;
        if (payload.signaturePngBase64) {
          signaturePngBytes = decodeBase64Data(payload.signaturePngBase64);
        } else if (payload.useSavedSignature && fs.existsSync(SAVED_SIGNATURE_PATH)) {
          signaturePngBytes = fs.readFileSync(SAVED_SIGNATURE_PATH);
        }

        if (!signaturePngBytes || signaturePngBytes.length < 32) {
          return sendJson(res, 400, { error: "Signature image is required" });
        }

        const placements = Array.isArray(payload.placements) ? payload.placements : [];
        if (placements.length === 0) {
          return sendJson(res, 400, { error: "At least one signature placement is required" });
        }

        const result = await signAndAnchorDocument({
          pdfBytes,
          originalFilename: payload.filename || "document.pdf",
          documentTitle: payload.documentTitle || "",
          counterparty: payload.counterparty || "",
          placements,
          signaturePngBytes,
          skipNetworkAnchors: Boolean(payload.skipNetworkAnchors),
          skipGitPush: Boolean(payload.skipGitPush),
          proofsRoot,
        });

        pruneDownloads();
        const token = crypto.randomBytes(18).toString("base64url");
        downloadCache.set(token, {
          buffer: result.signedPdfBuffer,
          filename: result.filename,
          expiresAt: Date.now() + 15 * 60 * 1000,
        });

        return sendJson(res, 200, {
          ok: true,
          proof_id: result.proof_id,
          filename: result.filename,
          sha256: result.sha256,
          size_bytes: result.size_bytes,
          signed_at_utc: result.signed_at_utc,
          github_url: result.github_url,
          download_url: `/api/download/${token}`,
          checks: result.checks,
          manifest: result.manifest,
        });
      }

      // Download signed PDF
      if (method === "GET" && pathname.startsWith("/api/download/")) {
        pruneDownloads();
        const token = pathname.slice("/api/download/".length);
        const entry = downloadCache.get(token);
        if (!entry) {
          return sendJson(res, 404, { error: "Download expired or not found" });
        }
        const safeName = entry.filename.replace(/[^a-zA-Z0-9._-]/g, "_");
        res.writeHead(200, {
          "Content-Type": "application/pdf",
          "Content-Length": entry.buffer.length,
          "Content-Disposition": `attachment; filename="${safeName}"`,
          "Cache-Control": "no-store",
        });
        res.end(entry.buffer);
        return;
      }

      // Verify PDF
      if (method === "POST" && pathname === "/api/verify") {
        const bodyBuf = await readBody(req);
        const contentType = String(req.headers["content-type"] || "").toLowerCase();
        let pdfBytes;
        if (contentType.includes("application/json")) {
          const payload = JSON.parse(bodyBuf.toString("utf8"));
          pdfBytes = decodeBase64Data(payload.pdfBase64);
        } else {
          pdfBytes = bodyBuf;
        }
        if (!pdfBytes || pdfBytes.length < 16) {
          return sendJson(res, 400, { error: "Missing or invalid PDF data" });
        }
        const report = await verifyPdfAgainstLedger(pdfBytes, proofsRoot);
        return sendJson(res, 200, report);
      }

      // Vendor: PDF.js (served locally, zero CDN dependency)
      if (method === "GET" && pathname === "/vendor/pdfjs/pdf.min.mjs") {
        return serveFile(res, path.join(PDFJS_BUILD_DIR, "pdf.min.mjs"), "public, max-age=86400");
      }
      if (method === "GET" && pathname === "/vendor/pdfjs/pdf.worker.min.mjs") {
        return serveFile(res, path.join(PDFJS_BUILD_DIR, "pdf.worker.min.mjs"), "public, max-age=86400");
      }

      // Static frontend files
      if (method === "GET") {
        const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
        const resolved = path.resolve(PUBLIC_DIR, rel);
        if (!resolved.startsWith(PUBLIC_DIR)) {
          res.writeHead(403);
          res.end("Forbidden");
          return;
        }
        return serveFile(res, resolved);
      }

      sendJson(res, 404, { error: "Not Found" });
    } catch (err) {
      const code = err.statusCode || 500;
      sendJson(res, code, { error: err.message || "Internal server error" });
    }
  });
}

// Start server when executed directly
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const host = process.env.HOST || "127.0.0.1";
  const port = Number(process.env.PORT || 8895);
  const server = createAppServer();
  server.listen(port, host, () => {
    console.log(`ce-sign-web listening on http://${host}:${port}`);
  });
}
