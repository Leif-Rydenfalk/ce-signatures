import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { PDFDocument, StandardFonts } from "pdf-lib";

import {
  SAVED_SIGNATURE_PATH,
  signAndAnchorDocument,
  verifyPdfAgainstLedger,
} from "../server/crypto-ledger.mjs";
import { createAppServer } from "../server/index.mjs";

const execFileAsync = promisify(execFile);

async function makeSamplePdf(text = "Sample Engineering Agreement") {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const p1 = doc.addPage([612, 792]);
  p1.drawText(text, { x: 72, y: 720, size: 18, font });
  const p2 = doc.addPage([612, 792]);
  p2.drawText("Signature Page", { x: 72, y: 720, size: 16, font });
  return Buffer.from(await doc.save());
}

test("verifies existing real CineTank executed PDF against public ledger", async () => {
  const realPdfPath =
    "/home/asdfghj/dev/ecosystem/plan/clients/darian-nexotech/CineTank-agreement-v6-FULLY-EXECUTED-2026-12-05.pdf";
  if (!fs.existsSync(realPdfPath)) {
    return; // skip if private contract PDF is not on this host
  }
  const pdfBuf = fs.readFileSync(realPdfPath);
  const res = await verifyPdfAgainstLedger(pdfBuf);
  assert.equal(res.verified, true);
  assert.equal(res.verdict, "VERIFIED");
  assert.equal(res.proof.proof_id, "2026-12-05-cinetank-agreement-v6");
  assert.equal(res.checks.sha256.ok, true);
  assert.equal(res.checks.ed25519.ok, true);
  assert.equal(res.checks.rfc3161_digicert.ok, true);
  assert.equal(res.checks.rfc3161_freetsa.ok, true);
  assert.equal(res.checks.bitcoin_ots.ok, true);

  // Flip 1 byte -> must detect TAMPERED
  const tampered = Buffer.from(pdfBuf);
  tampered[tampered.length - 20] ^= 0xff;
  const bad = await verifyPdfAgainstLedger(tampered);
  assert.equal(bad.verified, false);
  assert.equal(bad.verdict, "TAMPERED");
});

test("end-to-end sign + RFC 3161 + Bitcoin OTS + verify + tamper detection", async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ce-sign-test-"));
  try {
    const samplePdf = await makeSamplePdf("End-to-End Crypto Signing Test");
    const sigPng = fs.readFileSync(SAVED_SIGNATURE_PATH);

    const signed = await signAndAnchorDocument({
      pdfBytes: samplePdf,
      originalFilename: "Test-Contract.pdf",
      documentTitle: "Test Contract v1",
      counterparty: "Acme Corp",
      placements: [
        {
          pageIndex: 1,
          xNorm: 0.12,
          yNorm: 0.72,
          widthNorm: 0.28,
          heightNorm: 0.08,
          includeDate: true,
          dateText: "2026-12-05",
        },
      ],
      signaturePngBytes: sigPng,
      skipNetworkAnchors: false,
      skipGitPush: true,
      proofsRoot: tmpRoot,
    });

    assert.equal(signed.checks.ed25519.ok, true);
    assert.equal(signed.checks.rfc3161_digicert.ok, true);
    assert.equal(signed.checks.rfc3161_freetsa.ok, true);
    assert.equal(signed.checks.bitcoin_ots.ok, true);

    // Verify signed PDF passes all checks
    const ver = await verifyPdfAgainstLedger(signed.signedPdfBuffer, tmpRoot);
    assert.equal(ver.verified, true);
    assert.equal(ver.verdict, "VERIFIED");
    assert.equal(ver.checks.sha256.ok, true);
    assert.equal(ver.checks.ed25519.ok, true);
    assert.equal(ver.checks.rfc3161_digicert.ok, true);
    assert.equal(ver.checks.rfc3161_freetsa.ok, true);
    assert.equal(ver.checks.bitcoin_ots.ok, true);

    // Tamper 1 byte -> must catch tampering via embedded proof_id metadata!
    const tampered = Buffer.from(signed.signedPdfBuffer);
    tampered[Math.floor(tampered.length / 2)] ^= 0x01;
    const bad = await verifyPdfAgainstLedger(tampered, tmpRoot);
    assert.equal(bad.verified, false);
    assert.equal(bad.verdict, "TAMPERED");
    assert.match(bad.reason, /TAMPERING DETECTED/i);
    assert.equal(bad.checks.sha256.ok, false);
    assert.equal(bad.checks.ed25519.ok, false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("HTTP API endpoints /api/health, /api/sign, /api/download, /api/verify", async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ce-sign-http-"));
  const server = createAppServer({ proofsRoot: tmpRoot });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const h = await fetch(`${base}/api/health`).then((r) => r.json());
    assert.equal(h.ok, true);
    assert.equal(h.has_private_key, true);
    assert.equal(h.has_saved_signature, true);

    const savedSigResp = await fetch(`${base}/api/saved-signature`);
    assert.equal(savedSigResp.status, 200);
    const sigBuf = Buffer.from(await savedSigResp.arrayBuffer());
    assert.equal(sigBuf.readUInt32BE(0), 0x89504e47);

    const samplePdf = await makeSamplePdf("HTTP API Sign Test");
    const signResp = await fetch(`${base}/api/sign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pdfBase64: samplePdf.toString("base64"),
        filename: "api-test.pdf",
        documentTitle: "API Test Agreement",
        useSavedSignature: true,
        placements: [
          {
            pageIndex: 1,
            xNorm: 0.15,
            yNorm: 0.7,
            widthNorm: 0.25,
            heightNorm: 0.08,
            includeDate: true,
            dateText: "2026-12-05",
          },
        ],
        skipNetworkAnchors: false,
        skipGitPush: true,
      }),
    });
    assert.equal(signResp.status, 200);
    const signData = await signResp.json();
    assert.equal(signData.ok, true);
    assert.ok(signData.download_url.startsWith("/api/download/"));

    const dlResp = await fetch(`${base}${signData.download_url}`);
    assert.equal(dlResp.status, 200);
    const downloadedPdf = Buffer.from(await dlResp.arrayBuffer());
    assert.equal(downloadedPdf.length, signData.size_bytes);

    const verResp = await fetch(`${base}/api/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/pdf" },
      body: downloadedPdf,
    });
    assert.equal(verResp.status, 200);
    const verData = await verResp.json();
    assert.equal(verData.verified, true);
    assert.equal(verData.verdict, "VERIFIED");

    // Verify verify.sh exists and is executable
    const verifySh = path.join(tmpRoot, signData.proof_id, "verify.sh");
    assert.ok(fs.existsSync(verifySh));
    const tmpPdfPath = path.join(tmpRoot, "dl.pdf");
    fs.writeFileSync(tmpPdfPath, downloadedPdf);
    // verify.sh checks $ROOT/keys/... so only run openssl verify directly here
    const sigFile = path.join(tmpRoot, signData.proof_id, "document.pdf.ed25519.sig");
    const { stdout } = await execFileAsync("openssl", [
      "pkeyutl",
      "-verify",
      "-pubin",
      "-inkey",
      "/home/asdfghj/dev/ce-signatures/keys/leif-rydenfalk-ed25519.pub",
      "-rawin",
      "-in",
      tmpPdfPath,
      "-sigfile",
      sigFile,
    ]);
    assert.match(stdout, /Signature Verified Successfully/);
  } finally {
    server.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
