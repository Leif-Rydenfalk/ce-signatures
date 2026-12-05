import * as pdfjsLib from "/vendor/pdfjs/pdf.min.mjs";

pdfjsLib.GlobalWorkerOptions.workerSrc = "/vendor/pdfjs/pdf.worker.min.mjs";

// ---------- State ----------
const state = {
  pdfDoc: null,
  pdfBytes: null,
  pdfFilename: "",
  pageNum: 1,
  numPages: 0,
  zoom: 1.15,
  renderTask: null,
  // Signature image (PNG data URL)
  signatureDataUrl: null,
  signatureAspect: 3.5, // width / height
  inkColor: "#0f172a",
  strokes: [], // array of { color, points: [{x,y}] }
  // Placements: [{ id, pageIndex (0-based), xNorm, yNorm, widthNorm, heightNorm }]
  placements: [],
  activePlacementId: null,
  hasSavedSignature: false,
};

// ---------- DOM ----------
const $ = (id) => document.getElementById(id);

const tabButtons = document.querySelectorAll(".tab");
const panelSign = $("panel-sign");
const panelVerify = $("panel-verify");

const keyPillText = $("key-pill-text");
const githubLedgerLink = $("github-ledger-link");

const pdfDropzone = $("pdf-dropzone");
const pdfFileInput = $("pdf-file-input");
const pdfWorkspace = $("pdf-workspace");
const pdfFilenameEl = $("pdf-filename");
const pageIndicator = $("page-indicator");
const zoomIndicator = $("zoom-indicator");
const pdfCanvas = $("pdf-canvas");
const overlayLayer = $("overlay-layer");
const pdfStage = $("pdf-stage");

const sigCanvas = $("sig-canvas");
const sigCtx = sigCanvas.getContext("2d");
const sigPadHint = $("sig-pad-hint");
const sigStatus = $("sig-status");

const chkIncludeDate = $("chk-include-date");
const inputDate = $("input-date");
const inputTitle = $("input-title");
const inputCounterparty = $("input-counterparty");
const placementsSummary = $("placements-summary");

const btnUseSaved = $("btn-use-saved");
const btnUndoSig = $("btn-undo-sig");
const btnClearSig = $("btn-clear-sig");
const btnSaveSig = $("btn-save-sig");
const btnSignAnchor = $("btn-sign-anchor");
const signProgress = $("sign-progress");
const signError = $("sign-error");
const signResult = $("sign-result");

const verifyDropzone = $("verify-dropzone");
const verifyFileInput = $("verify-file-input");
const verifyLoading = $("verify-loading");
const verifyReport = $("verify-report");
const ledgerList = $("ledger-list");
const ledgerCount = $("ledger-count");

// Set default UTC date
inputDate.value = new Date().toISOString().slice(0, 10);

// ---------- Tabs ----------
tabButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tab;
    tabButtons.forEach((b) => {
      const active = b.dataset.tab === target;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    panelSign.classList.toggle("active", target === "sign");
    panelVerify.classList.toggle("active", target === "verify");
    if (target === "verify") {
      loadLedgerInfo();
    }
  });
});

// ---------- Utilities ----------
function arrayBufferToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function updateSignButtonState() {
  const ready = Boolean(state.pdfBytes && state.signatureDataUrl && state.placements.length > 0);
  btnSignAnchor.disabled = !ready;

  if (!state.pdfBytes) {
    placementsSummary.textContent = "No PDF loaded yet.";
  } else if (!state.signatureDataUrl) {
    placementsSummary.textContent = "Draw a signature or click 'Use saved signature' to place it on the PDF.";
  } else if (state.placements.length === 0) {
    placementsSummary.textContent = "Click '+ Place Here' to place your signature on the current page.";
  } else {
    const pages = [...new Set(state.placements.map((p) => p.pageIndex + 1))].sort((a, b) => a - b);
    placementsSummary.textContent = `${state.placements.length} signature placement(s) on page ${pages.join(", ")}. Drag to move, corner handle to resize.`;
  }
}

// ---------- Load Server Info & Ledger ----------
async function loadLedgerInfo() {
  try {
    const resp = await fetch("/api/info");
    if (!resp.ok) throw new Error("Failed to load info");
    const info = await resp.json();
    keyPillText.textContent = `ED25519:${info.short_fingerprint} · ${info.proofs.length} proofs`;
    githubLedgerLink.href = info.github_repo;
    state.hasSavedSignature = Boolean(info.has_saved_signature);
    btnUseSaved.disabled = !state.hasSavedSignature;

    ledgerCount.textContent = `${info.proofs.length} anchored document(s)`;
    if (info.proofs.length === 0) {
      ledgerList.innerHTML = `<div class="subtle-status">No anchored proofs yet.</div>`;
    } else {
      ledgerList.innerHTML = info.proofs
        .map(
          (p) => `
        <div class="ledger-item">
          <div class="ledger-item-main">
            <div class="ledger-item-title">${escapeHtml(p.document_title || p.proof_id)}</div>
            <div class="ledger-item-sub">${escapeHtml(p.signed_at_utc)} · SHA-256 ${escapeHtml((p.sha256 || "").slice(0, 20))}…</div>
          </div>
          <a class="btn btn-ghost btn-sm" href="${escapeHtml(p.github_url)}" target="_blank" rel="noopener">Proof ↗</a>
        </div>`
        )
        .join("");
    }
  } catch {
    keyPillText.textContent = "Key status unavailable";
  }
}

// ---------- PDF Loading & Rendering ----------
async function loadPdfFile(file) {
  if (!file) return;
  const buf = new Uint8Array(await file.arrayBuffer());
  state.pdfBytes = buf;
  state.pdfFilename = file.name || "document.pdf";
  state.placements = [];
  state.activePlacementId = null;

  pdfFilenameEl.textContent = state.pdfFilename;
  if (!inputTitle.value.trim()) {
    inputTitle.value = state.pdfFilename.replace(/\.pdf$/i, "").replace(/[-_]+/g, " ");
  }

  // Clone buffer because pdf.js transfers it to worker
  const loadingTask = pdfjsLib.getDocument({ data: buf.slice() });
  state.pdfDoc = await loadingTask.promise;
  state.numPages = state.pdfDoc.numPages;
  state.pageNum = state.numPages; // Default to last page (where signatures usually go)

  pdfDropzone.classList.add("hidden");
  pdfWorkspace.classList.remove("hidden");
  signResult.classList.add("hidden");
  signError.classList.add("hidden");

  await renderCurrentPage();

  if (state.signatureDataUrl) {
    addPlacementOnCurrentPage();
  }
  updateSignButtonState();
}

async function renderCurrentPage() {
  if (!state.pdfDoc) return;
  if (state.renderTask) {
    try {
      state.renderTask.cancel();
    } catch {}
  }

  const page = await state.pdfDoc.getPage(state.pageNum);
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const viewport = page.getViewport({ scale: state.zoom });

  pdfCanvas.width = Math.floor(viewport.width * dpr);
  pdfCanvas.height = Math.floor(viewport.height * dpr);
  pdfCanvas.style.width = `${Math.floor(viewport.width)}px`;
  pdfCanvas.style.height = `${Math.floor(viewport.height)}px`;

  pdfStage.style.width = `${Math.floor(viewport.width)}px`;
  pdfStage.style.height = `${Math.floor(viewport.height)}px`;

  const ctx = pdfCanvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  state.renderTask = page.render({ canvasContext: ctx, viewport });
  try {
    await state.renderTask.promise;
  } catch (err) {
    if (err?.name !== "RenderingCancelledException") throw err;
  }

  pageIndicator.textContent = `Page ${state.pageNum} / ${state.numPages}`;
  zoomIndicator.textContent = `${Math.round(state.zoom * 100)}%`;
  $("btn-prev-page").disabled = state.pageNum <= 1;
  $("btn-next-page").disabled = state.pageNum >= state.numPages;

  renderOverlays();
}

// ---------- Signature Placements Overlay ----------
function addPlacementOnCurrentPage() {
  if (!state.pdfDoc || !state.signatureDataUrl) return;
  const pageW = pdfStage.clientWidth || 600;
  const pageH = pdfStage.clientHeight || 800;
  const widthNorm = 0.28;
  const heightNorm = Math.max(0.04, Math.min(0.2, (widthNorm * pageW) / state.signatureAspect / pageH));

  const placement = {
    id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now() + Math.random()),
    pageIndex: state.pageNum - 1,
    xNorm: 0.12,
    yNorm: Math.max(0.1, 0.78 - heightNorm),
    widthNorm,
    heightNorm,
  };
  state.placements.push(placement);
  state.activePlacementId = placement.id;
  renderOverlays();
  updateSignButtonState();
}

function renderOverlays() {
  overlayLayer.innerHTML = "";
  if (!state.pdfDoc || !state.signatureDataUrl) return;

  const pageIdx = state.pageNum - 1;
  const pagePlacements = state.placements.filter((p) => p.pageIndex === pageIdx);

  for (const p of pagePlacements) {
    const box = document.createElement("div");
    box.className = "sig-box" + (p.id === state.activePlacementId ? " active" : "");
    box.dataset.id = p.id;
    box.style.left = `${p.xNorm * 100}%`;
    box.style.top = `${p.yNorm * 100}%`;
    box.style.width = `${p.widthNorm * 100}%`;
    box.style.height = `${p.heightNorm * 100}%`;

    const img = document.createElement("img");
    img.src = state.signatureDataUrl;
    img.alt = "Signature";
    box.appendChild(img);

    if (chkIncludeDate.checked && inputDate.value.trim()) {
      const dateEl = document.createElement("div");
      dateEl.className = "sig-box-date";
      dateEl.textContent = `Signed: ${inputDate.value.trim()}`;
      box.appendChild(dateEl);
    }

    const delBtn = document.createElement("button");
    delBtn.className = "sig-box-delete";
    delBtn.type = "button";
    delBtn.title = "Remove placement";
    delBtn.textContent = "×";
    delBtn.addEventListener("pointerdown", (e) => e.stopPropagation());
    delBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      state.placements = state.placements.filter((item) => item.id !== p.id);
      renderOverlays();
      updateSignButtonState();
    });
    box.appendChild(delBtn);

    const resizeHandle = document.createElement("div");
    resizeHandle.className = "sig-box-resize";
    resizeHandle.title = "Drag to resize";
    box.appendChild(resizeHandle);

    // Drag to move
    box.addEventListener("pointerdown", (e) => {
      if (e.target === resizeHandle || e.target === delBtn) return;
      e.preventDefault();
      state.activePlacementId = p.id;
      box.setPointerCapture(e.pointerId);
      const stageRect = pdfStage.getBoundingClientRect();
      const startX = e.clientX;
      const startY = e.clientY;
      const origX = p.xNorm;
      const origY = p.yNorm;

      const onMove = (ev) => {
        const dx = (ev.clientX - startX) / stageRect.width;
        const dy = (ev.clientY - startY) / stageRect.height;
        p.xNorm = Math.max(0, Math.min(1 - p.widthNorm, origX + dx));
        p.yNorm = Math.max(0, Math.min(1 - p.heightNorm, origY + dy));
        box.style.left = `${p.xNorm * 100}%`;
        box.style.top = `${p.yNorm * 100}%`;
      };
      const onUp = () => {
        box.removeEventListener("pointermove", onMove);
        box.removeEventListener("pointerup", onUp);
      };
      box.addEventListener("pointermove", onMove);
      box.addEventListener("pointerup", onUp);
    });

    // Drag to resize
    resizeHandle.addEventListener("pointerdown", (e) => {
      e.preventDefault();
      e.stopPropagation();
      resizeHandle.setPointerCapture(e.pointerId);
      const stageRect = pdfStage.getBoundingClientRect();
      const startX = e.clientX;
      const origW = p.widthNorm;

      const onMove = (ev) => {
        const dx = (ev.clientX - startX) / stageRect.width;
        const newW = Math.max(0.08, Math.min(1 - p.xNorm, origW + dx));
        const newH = Math.max(
          0.025,
          Math.min(1 - p.yNorm, (newW * stageRect.width) / state.signatureAspect / stageRect.height)
        );
        p.widthNorm = newW;
        p.heightNorm = newH;
        box.style.width = `${p.widthNorm * 100}%`;
        box.style.height = `${p.heightNorm * 100}%`;
      };
      const onUp = () => {
        resizeHandle.removeEventListener("pointermove", onMove);
        resizeHandle.removeEventListener("pointerup", onUp);
      };
      resizeHandle.addEventListener("pointermove", onMove);
      resizeHandle.addEventListener("pointerup", onUp);
    });

    overlayLayer.appendChild(box);
  }
}

// ---------- Signature Drawing Canvas ----------
let drawing = false;
let currentStroke = null;

function getCanvasPoint(e) {
  const rect = sigCanvas.getBoundingClientRect();
  return {
    x: ((e.clientX - rect.left) / rect.width) * sigCanvas.width,
    y: ((e.clientY - rect.top) / rect.height) * sigCanvas.height,
  };
}

function redrawSignatureCanvas() {
  sigCtx.clearRect(0, 0, sigCanvas.width, sigCanvas.height);
  for (const stroke of state.strokes) {
    const pts = stroke.points;
    if (pts.length === 0) continue;
    sigCtx.strokeStyle = stroke.color;
    sigCtx.lineWidth = 3.2;
    sigCtx.lineCap = "round";
    sigCtx.lineJoin = "round";
    sigCtx.beginPath();
    if (pts.length === 1) {
      sigCtx.arc(pts[0].x, pts[0].y, 1.8, 0, Math.PI * 2);
      sigCtx.fillStyle = stroke.color;
      sigCtx.fill();
    } else {
      sigCtx.moveTo(pts[0].x, pts[0].y);
      for (let i = 1; i < pts.length - 1; i++) {
        const midX = (pts[i].x + pts[i + 1].x) / 2;
        const midY = (pts[i].y + pts[i + 1].y) / 2;
        sigCtx.quadraticCurveTo(pts[i].x, pts[i].y, midX, midY);
      }
      const last = pts[pts.length - 1];
      sigCtx.lineTo(last.x, last.y);
      sigCtx.stroke();
    }
  }
}

function trimCanvasToPngDataUrl() {
  const w = sigCanvas.width;
  const h = sigCanvas.height;
  const imgData = sigCtx.getImageData(0, 0, w, h).data;
  let minX = w, minY = h, maxX = 0, maxY = 0;
  let hasInk = false;
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      if (imgData[(y * w + x) * 4 + 3] > 10) {
        hasInk = true;
        if (x < minX) minX = x;
        if (y < minY) minY = y;
        if (x > maxX) maxX = x;
        if (y > maxY) maxY = y;
      }
    }
  }
  if (!hasInk) return null;
  const pad = 10;
  minX = Math.max(0, minX - pad);
  minY = Math.max(0, minY - pad);
  maxX = Math.min(w, maxX + pad);
  maxY = Math.min(h, maxY + pad);
  const cw = Math.max(10, maxX - minX);
  const ch = Math.max(10, maxY - minY);
  const tmp = document.createElement("canvas");
  tmp.width = cw;
  tmp.height = ch;
  tmp.getContext("2d").drawImage(sigCanvas, minX, minY, cw, ch, 0, 0, cw, ch);
  return { dataUrl: tmp.toDataURL("image/png"), aspect: cw / ch };
}

function applyDrawnSignature() {
  const trimmed = trimCanvasToPngDataUrl();
  if (!trimmed) {
    state.signatureDataUrl = null;
    sigPadHint.classList.remove("hidden");
    renderOverlays();
    updateSignButtonState();
    return;
  }
  sigPadHint.classList.add("hidden");
  state.signatureDataUrl = trimmed.dataUrl;
  state.signatureAspect = trimmed.aspect;
  sigStatus.textContent = "Using live drawn signature.";

  if (state.pdfDoc && state.placements.length === 0) {
    addPlacementOnCurrentPage();
  } else {
    renderOverlays();
    updateSignButtonState();
  }
}

sigCanvas.addEventListener("pointerdown", (e) => {
  e.preventDefault();
  sigCanvas.setPointerCapture(e.pointerId);
  drawing = true;
  sigPadHint.classList.add("hidden");
  currentStroke = { color: state.inkColor, points: [getCanvasPoint(e)] };
  state.strokes.push(currentStroke);
  redrawSignatureCanvas();
});

sigCanvas.addEventListener("pointermove", (e) => {
  if (!drawing || !currentStroke) return;
  currentStroke.points.push(getCanvasPoint(e));
  redrawSignatureCanvas();
});

const finishStroke = () => {
  if (!drawing) return;
  drawing = false;
  currentStroke = null;
  applyDrawnSignature();
};
sigCanvas.addEventListener("pointerup", finishStroke);
sigCanvas.addEventListener("pointercancel", finishStroke);

document.querySelectorAll(".swatch").forEach((sw) => {
  sw.addEventListener("click", () => {
    document.querySelectorAll(".swatch").forEach((s) => s.classList.remove("active"));
    sw.classList.add("active");
    state.inkColor = sw.dataset.color;
  });
});

btnClearSig.addEventListener("click", () => {
  state.strokes = [];
  state.signatureDataUrl = null;
  redrawSignatureCanvas();
  sigPadHint.classList.remove("hidden");
  sigStatus.textContent = "Signature cleared.";
  renderOverlays();
  updateSignButtonState();
});

btnUndoSig.addEventListener("click", () => {
  state.strokes.pop();
  redrawSignatureCanvas();
  applyDrawnSignature();
});

btnUseSaved.addEventListener("click", async () => {
  try {
    const resp = await fetch("/api/saved-signature");
    if (!resp.ok) throw new Error("Saved signature not found");
    const blob = await resp.blob();
    const dataUrl = await new Promise((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.readAsDataURL(blob);
    });
    const img = new Image();
    await new Promise((resolve, reject) => {
      img.onload = resolve;
      img.onerror = reject;
      img.src = dataUrl;
    });
    // Render preview onto sigCanvas
    state.strokes = [];
    sigCtx.clearRect(0, 0, sigCanvas.width, sigCanvas.height);
    const scale = Math.min((sigCanvas.width - 40) / img.width, (sigCanvas.height - 24) / img.height);
    const dw = img.width * scale;
    const dh = img.height * scale;
    sigCtx.drawImage(img, (sigCanvas.width - dw) / 2, (sigCanvas.height - dh) / 2, dw, dh);
    sigPadHint.classList.add("hidden");

    state.signatureDataUrl = dataUrl;
    state.signatureAspect = img.width / img.height;
    sigStatus.textContent = "Loaded Leif's saved handwritten signature PNG.";

    if (state.pdfDoc && state.placements.length === 0) {
      addPlacementOnCurrentPage();
    } else {
      renderOverlays();
      updateSignButtonState();
    }
  } catch (err) {
    sigStatus.textContent = `Could not load saved signature: ${err.message}`;
  }
});

btnSaveSig.addEventListener("click", async () => {
  if (!state.signatureDataUrl) {
    sigStatus.textContent = "Draw a signature first before saving.";
    return;
  }
  try {
    const resp = await fetch("/api/saved-signature", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signaturePngBase64: state.signatureDataUrl }),
    });
    if (!resp.ok) throw new Error("Failed to save");
    state.hasSavedSignature = true;
    btnUseSaved.disabled = false;
    sigStatus.textContent = "Saved as Leif's default signature.";
  } catch (err) {
    sigStatus.textContent = `Save failed: ${err.message}`;
  }
});

// ---------- PDF Toolbar Controls ----------
$("btn-prev-page").addEventListener("click", () => {
  if (state.pageNum > 1) {
    state.pageNum--;
    renderCurrentPage();
  }
});

$("btn-next-page").addEventListener("click", () => {
  if (state.pageNum < state.numPages) {
    state.pageNum++;
    renderCurrentPage();
  }
});

$("btn-zoom-in").addEventListener("click", () => {
  state.zoom = Math.min(2.5, +(state.zoom + 0.15).toFixed(2));
  renderCurrentPage();
});

$("btn-zoom-out").addEventListener("click", () => {
  state.zoom = Math.max(0.6, +(state.zoom - 0.15).toFixed(2));
  renderCurrentPage();
});

$("btn-add-placement").addEventListener("click", () => {
  if (!state.signatureDataUrl) {
    sigStatus.textContent = "Draw a signature or click 'Use saved signature' first.";
    return;
  }
  addPlacementOnCurrentPage();
});

chkIncludeDate.addEventListener("change", renderOverlays);
inputDate.addEventListener("input", renderOverlays);

// ---------- Dropzones ----------
function wireDropzone(zone, input, onFile) {
  input.addEventListener("change", () => {
    if (input.files && input.files[0]) {
      onFile(input.files[0]);
      input.value = "";
    }
  });
  ["dragenter", "dragover"].forEach((ev) => {
    zone.addEventListener(ev, (e) => {
      e.preventDefault();
      zone.classList.add("dragover");
    });
  });
  ["dragleave", "drop"].forEach((ev) => {
    zone.addEventListener(ev, (e) => {
      e.preventDefault();
      zone.classList.remove("dragover");
    });
  });
  zone.addEventListener("drop", (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) onFile(file);
  });
}

wireDropzone(pdfDropzone, pdfFileInput, loadPdfFile);
wireDropzone(verifyDropzone, verifyFileInput, verifyPdfFile);

// ---------- Sign & Anchor Action ----------
btnSignAnchor.addEventListener("click", async () => {
  if (!state.pdfBytes || !state.signatureDataUrl || state.placements.length === 0) return;

  btnSignAnchor.disabled = true;
  signProgress.classList.remove("hidden");
  signError.classList.add("hidden");
  signResult.classList.add("hidden");

  try {
    const includeDate = chkIncludeDate.checked;
    const dateText = inputDate.value.trim();

    const payload = {
      pdfBase64: arrayBufferToBase64(state.pdfBytes),
      filename: state.pdfFilename,
      documentTitle: inputTitle.value.trim(),
      counterparty: inputCounterparty.value.trim(),
      signaturePngBase64: state.signatureDataUrl,
      placements: state.placements.map((p) => ({
        pageIndex: p.pageIndex,
        xNorm: p.xNorm,
        yNorm: p.yNorm,
        widthNorm: p.widthNorm,
        heightNorm: p.heightNorm,
        includeDate,
        dateText,
      })),
    };

    const resp = await fetch("/api/sign", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      throw new Error(data.error || "Signing failed");
    }

    $("res-proof-id").textContent = data.proof_id;
    $("res-sha256").textContent = data.sha256;
    $("res-time").textContent = data.signed_at_utc;
    $("res-download").href = data.download_url;
    $("res-download").download = data.filename;
    $("res-github").href = data.github_url;

    const checks = [
      { label: "Ed25519", ok: data.checks?.ed25519?.ok },
      { label: "DigiCert TSA", ok: data.checks?.rfc3161_digicert?.ok },
      { label: "FreeTSA", ok: data.checks?.rfc3161_freetsa?.ok },
      { label: "Bitcoin OTS", ok: data.checks?.bitcoin_ots?.ok },
      { label: "GitHub Push", ok: data.checks?.github_ledger?.ok },
    ];
    $("res-checks").innerHTML = checks
      .map(
        (c) =>
          `<span class="mini-pill ${c.ok ? "ok" : "warn"}">${c.ok ? "✓" : "!"} ${escapeHtml(c.label)}</span>`
      )
      .join("");

    signResult.classList.remove("hidden");
    loadLedgerInfo();

    // Automatically trigger browser download of the signed PDF
    const a = document.createElement("a");
    a.href = data.download_url;
    a.download = data.filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } catch (err) {
    signError.textContent = err.message || "Unexpected signing error";
    signError.classList.remove("hidden");
  } finally {
    signProgress.classList.add("hidden");
    updateSignButtonState();
  }
});

// ---------- Verify PDF ----------
async function verifyPdfFile(file) {
  if (!file) return;
  verifyLoading.classList.remove("hidden");
  verifyReport.classList.add("hidden");

  try {
    const buf = new Uint8Array(await file.arrayBuffer());
    const resp = await fetch("/api/verify", {
      method: "POST",
      headers: { "Content-Type": "application/pdf" },
      body: buf,
    });
    const report = await resp.json();
    if (!resp.ok) throw new Error(report.error || "Verification failed");

    const isVerified = Boolean(report.verified);
    const banner = $("verdict-banner");
    banner.className = `verdict-banner ${isVerified ? "verified" : "tampered"}`;
    $("verdict-icon").textContent = isVerified ? "✓" : "✕";
    $("verdict-title").textContent = isVerified
      ? "VERIFIED — AUTHENTIC & UNALTERED"
      : "TAMPERED — VERIFICATION FAILED";
    $("verdict-reason").textContent = report.reason || "";

    const ghLink = $("verdict-github");
    if (report.proof?.github_url) {
      ghLink.href = report.proof.github_url;
      ghLink.classList.remove("hidden");
    } else {
      ghLink.classList.add("hidden");
    }

    $("ver-filename").textContent = file.name;
    $("ver-proof-id").textContent = report.proof?.proof_id || "Not anchored";
    $("ver-signed-at").textContent = report.proof?.signed_at_utc || "—";
    $("ver-sha256").textContent = report.actual_sha256 || "—";

    const c = report.checks || {};
    const cards = [
      {
        title: "SHA-256 Digest",
        ok: c.sha256?.ok,
        detail: c.sha256?.ok
          ? "Exact byte-for-byte match with public ledger document.sha256."
          : c.sha256?.expected
            ? `Mismatch! Expected ${c.sha256.expected.slice(0, 16)}…, got ${c.sha256.actual.slice(0, 16)}….`
            : "Hash not present in public ledger.",
      },
      {
        title: "Ed25519 Signature",
        ok: c.ed25519?.ok,
        detail: c.ed25519?.ok
          ? `Cryptographically verified against ${c.ed25519.signer || "Leif Adamec Rydenfalk"}'s public key.`
          : c.ed25519?.error || "Signature verification failed.",
      },
      {
        title: "DigiCert RFC 3161 TSA",
        ok: c.rfc3161_digicert?.ok,
        detail: c.rfc3161_digicert?.ok
          ? `Granted · ${c.rfc3161_digicert.timestamp}`
          : c.rfc3161_digicert?.error || "DigiCert timestamp invalid or missing.",
      },
      {
        title: "FreeTSA RFC 3161 TSA",
        ok: c.rfc3161_freetsa?.ok,
        detail: c.rfc3161_freetsa?.ok
          ? `Granted · ${c.rfc3161_freetsa.timestamp}`
          : c.rfc3161_freetsa?.error || "FreeTSA timestamp invalid or missing.",
      },
      {
        title: "Bitcoin OpenTimestamps",
        ok: c.bitcoin_ots?.ok,
        detail: c.bitcoin_ots?.ok
          ? `${c.bitcoin_ots.status} (${c.bitcoin_ots.size_bytes} bytes)`
          : c.bitcoin_ots?.error || "OpenTimestamps proof invalid or missing.",
      },
    ];

    $("verify-checks-grid").innerHTML = cards
      .map(
        (card) => `
      <div class="check-card ${card.ok ? "pass" : "fail"}">
        <div class="check-card-head">
          <span>${escapeHtml(card.title)}</span>
          <span class="check-status">${card.ok ? "PASS" : "FAIL"}</span>
        </div>
        <div class="check-detail">${escapeHtml(card.detail)}</div>
      </div>`
      )
      .join("");

    verifyReport.classList.remove("hidden");
  } catch (err) {
    const banner = $("verdict-banner");
    banner.className = "verdict-banner tampered";
    $("verdict-icon").textContent = "!";
    $("verdict-title").textContent = "VERIFICATION ERROR";
    $("verdict-reason").textContent = err.message;
    verifyReport.classList.remove("hidden");
  } finally {
    verifyLoading.classList.add("hidden");
  }
}

// ---------- Init ----------
loadLedgerInfo();
updateSignButtonState();
