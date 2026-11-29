/**
 * Real Chrome DevTools Protocol (CDP) E2E test against isolated temporary backend + Vite + Chrome profiles.
 * Never touches user's default Chrome profile, data/db/docsign.db, live ports 8000/5173, or .docsign-ca/.docsign-tsa.
 */
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';

const ROOT = process.cwd();
const CHROME_PATH = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const QA_DIR = path.join(ROOT, 'docs', 'qa');
fs.mkdirSync(QA_DIR, { recursive: true });

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'docsign-e2e-'));
const DB_PATH = path.join(TMP_DIR, 'e2e.db').replace(/\\/g, '/');
const STORAGE_PATH = path.join(ROOT, 'data', 'tmp', `e2e-storage-${Date.now()}`);
fs.mkdirSync(STORAGE_PATH, { recursive: true });

const BACKEND_PORT = 8101;
const FRONTEND_PORT = 5174;
const CDP_PORT_ALICE = 9231;
const CDP_PORT_BOB = 9232;

function createMultiPageRotatedPdf(pythonExe, outPath) {
  const py = `
from pypdf import PdfWriter
w = PdfWriter()
w.add_blank_page(width=595, height=842)
p2 = w.add_blank_page(width=595, height=842)
p2.rotate(90)
with open(${JSON.stringify(outPath)}, 'wb') as f:
    w.write(f)
`;
  execFileSync(pythonExe, ['-c', py], { cwd: ROOT, stdio: 'pipe' });
}

async function waitForHttp(url, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok || res.status < 500) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timeout waiting for ${url}`);
}

class CDPClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve);
      this.ws.addEventListener('error', reject);
    });
    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      }
    });
  }
  async send(method, params = {}) {
    await this.ready;
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
    });
  }
  async eval(expression) {
    const res = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) {
      const msg = res.exceptionDetails.exception?.description || res.exceptionDetails.text || JSON.stringify(res.exceptionDetails);
      throw new Error(`JS error: ${msg}`);
    }
    return res.result?.value;
  }
  async screenshot(filename) {
    const res = await this.send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(QA_DIR, filename), Buffer.from(res.data, 'base64'));
  }
  close() {
    this.ws.close();
  }
}

async function waitForSelector(cdp, selector, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const found = await cdp.eval(`!!document.querySelector(${JSON.stringify(selector)})`);
    if (found) return;
    await new Promise((r) => setTimeout(r, 200));
  }
  const snippet = await cdp.eval(`document.body.innerText.slice(0, 400)`);
  throw new Error(`Selector timeout: ${selector} | body: ${JSON.stringify(snippet)}`);
}

async function waitForText(cdp, text, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const found = await cdp.eval(`document.body.innerText.includes(${JSON.stringify(text)})`);
    if (found) return;
    await new Promise((r) => setTimeout(r, 250));
  }
  const snippet = await cdp.eval(`document.body.innerText.slice(0, 500)`);
  throw new Error(`Text timeout: ${text} | body: ${JSON.stringify(snippet)}`);
}

async function waitForEnabledButton(cdp, labelSubstr, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const ready = await cdp.eval(`(() => {
      const btn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes(${JSON.stringify(labelSubstr)}));
      return !!btn && !btn.disabled;
    })()`);
    if (ready) return;
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Button enabled timeout: ${labelSubstr}`);
}

async function setInputValue(cdp, selector, val) {
  await cdp.eval(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(el, ${JSON.stringify(val)});
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
}

async function loginAndGenerateKey(cdp, email, password, keyPassphrase, captureKeyShot = false) {
  if (captureKeyShot) {
    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${FRONTEND_PORT}/register` });
    await waitForText(cdp, 'Tạo tài khoản mới');
    await new Promise((r) => setTimeout(r, 250));
    await cdp.screenshot('09_register_showcase.png');
  }
  await cdp.send('Page.navigate', { url: `http://127.0.0.1:${FRONTEND_PORT}/login` });
  await waitForSelector(cdp, 'input[type="email"]');
  await setInputValue(cdp, 'input[type="email"]', email);
  await setInputValue(cdp, 'input[type="password"]', password);
  await new Promise((r) => setTimeout(r, 150));
  await cdp.eval(`document.querySelector('button[type="submit"]').click()`);
  await waitForText(cdp, 'Tổng quan cá nhân');

  await cdp.send('Page.navigate', { url: `http://127.0.0.1:${FRONTEND_PORT}/keys` });
  await waitForText(cdp, 'Tạo khóa mới');
  await cdp.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Tạo khóa mới')).click()`);
  await waitForSelector(cdp, 'input[type="password"]');
  await cdp.eval(`(() => {
    const inputs = document.querySelectorAll('input[type="password"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    for (const inp of inputs) {
      setter.call(inp, ${JSON.stringify(keyPassphrase)});
      inp.dispatchEvent(new Event('input', { bubbles: true }));
    }
  })()`);
  await new Promise((r) => setTimeout(r, 150));
  await cdp.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.trim() === 'Tạo khóa').click()`);
  await waitForText(cdp, 'RSA-PSS-3072', 30000);
  if (captureKeyShot) {
    await new Promise((r) => setTimeout(r, 250));
    await cdp.screenshot('10_keys_redesigned.png');
  }
}

async function launchChrome(cdpPort, profileDir) {
  const proc = spawn(
    CHROME_PATH,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      `--remote-debugging-port=${cdpPort}`,
      `--user-data-dir=${profileDir}`,
      '--window-size=1440,960',
      'about:blank',
    ],
    { stdio: 'ignore' }
  );
  await waitForHttp(`http://127.0.0.1:${cdpPort}/json/version`);
  const targets = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();
  const pageTarget = targets.find((t) => t.type === 'page') || targets[0];
  const cdp = new CDPClient(pageTarget.webSocketDebuggerUrl);
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('DOM.enable');
  return { proc, cdp };
}

async function uploadPdf(cdp, filePath) {
  await cdp.send('Page.navigate', { url: `http://127.0.0.1:${FRONTEND_PORT}/documents` });
  await waitForSelector(cdp, 'input[type="file"]');
  const docNode = await cdp.send('DOM.getDocument');
  const fileInput = await cdp.send('DOM.querySelector', { nodeId: docNode.root.nodeId, selector: 'input[type="file"]' });
  await cdp.send('DOM.setFileInputFiles', { nodeId: fileInput.nodeId, files: [filePath] });
  await waitForText(cdp, path.basename(filePath), 20000);
}

async function main() {
  const pythonExe = path.join(ROOT, 'venv', 'Scripts', 'python.exe');
  const viteCfgPath = path.join(ROOT, 'frontend', 'vite.e2e.config.mjs');
  fs.writeFileSync(
    viteCfgPath,
    `import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
export default defineConfig({
  plugins: [react()],
  server: { port: ${FRONTEND_PORT}, host: '127.0.0.1', proxy: { '/api': { target: 'http://127.0.0.1:${BACKEND_PORT}', changeOrigin: true } } },
});\n`
  );

  const envBackend = {
    ...process.env,
    DATABASE_URL: `sqlite:///${DB_PATH}`,
    LOCAL_STORAGE_PATH: STORAGE_PATH,
    ENVIRONMENT: 'testing',
    DEBUG: 'false',
    PKI_ENABLED: 'false',
    TSA_ENABLED: 'false',
    CORS_ORIGINS: `http://localhost:${FRONTEND_PORT},http://127.0.0.1:${FRONTEND_PORT}`,
    PUBLIC_APP_BASE_URL: `http://127.0.0.1:${FRONTEND_PORT}`,
  };

  execFileSync(
    pythonExe,
    ['-c', 'from backend.app.core.database import Base, engine; import backend.app.models; Base.metadata.create_all(bind=engine)'],
    { cwd: ROOT, env: envBackend, stdio: 'inherit' }
  );

  const backend = spawn(
    pythonExe,
    ['-m', 'uvicorn', 'backend.app.main:app', '--host', '127.0.0.1', '--port', String(BACKEND_PORT)],
    { cwd: ROOT, env: envBackend, stdio: 'ignore' }
  );
  const frontend = spawn(
    'cmd.exe',
    ['/c', 'npx', 'vite', '--config', 'vite.e2e.config.mjs'],
    { cwd: path.join(ROOT, 'frontend'), stdio: 'ignore' }
  );

  let aliceBrowser;
  let bobBrowser;
  try {
    await waitForHttp(`http://127.0.0.1:${BACKEND_PORT}/health`);
    await waitForHttp(`http://127.0.0.1:${FRONTEND_PORT}/`);

    const regUser = async (email, fullName, password) => {
      const r = await fetch(`http://127.0.0.1:${BACKEND_PORT}/api/v1/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, full_name: fullName, password, confirm_password: password }),
      });
      if (!r.ok) throw new Error(`Register ${email} failed: ${await r.text()}`);
    };
    await regUser('e2e_alice@cyber.edu', 'Nguyễn Văn Ánh', 'Alice@Secure2026!');
    await regUser('e2e_bob@cyber.edu', 'Trần Minh Bảo', 'Bob@Secure2026!');

    aliceBrowser = await launchChrome(CDP_PORT_ALICE, path.join(TMP_DIR, 'chrome-alice'));
    bobBrowser = await launchChrome(CDP_PORT_BOB, path.join(TMP_DIR, 'chrome-bob'));
    const cdpAlice = aliceBrowser.cdp;
    const cdpBob = bobBrowser.cdp;

    // 1. Login + KeyGen in separate Chrome profiles
    await loginAndGenerateKey(cdpAlice, 'e2e_alice@cyber.edu', 'Alice@Secure2026!', 'KeyPassAlice@2026', true);
    await loginAndGenerateKey(cdpBob, 'e2e_bob@cyber.edu', 'Bob@Secure2026!', 'KeyPassBob@2026');

    // 2. Scenario A: Upload 2-page PDF (Page 2 rotated 90 deg), Visual Editor drag + resize + zoom + Unicode + QR Reservation + Page 2
    const pdfPath = path.join(TMP_DIR, 'e2e_contract.pdf');
    createMultiPageRotatedPdf(pythonExe, pdfPath);
    await uploadPdf(cdpAlice, pdfPath);

    await cdpAlice.eval(`document.querySelector('.document-list a').click()`);
    await waitForText(cdpAlice, 'Đóng dấu & QR');
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Đóng dấu & QR')).click()`);
    await waitForText(cdpAlice, 'Trình chỉnh vị trí dấu chữ ký & QR trực quan');
    await new Promise((r) => setTimeout(r, 1200));

    // Intercept Axios (XHR) QR reservation response while clicking Reserve QR button in Visual Editor
    await cdpAlice.eval(`(() => {
      window.__e2eQrRes = null;
      const origOpen = XMLHttpRequest.prototype.open;
      XMLHttpRequest.prototype.open = function(method, url, ...rest) {
        this.__e2eMethod = method;
        this.__e2eUrl = url;
        return origOpen.call(this, method, url, ...rest);
      };
      const origSend = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.send = function(...args) {
        this.addEventListener('load', () => {
          if (typeof this.__e2eUrl === 'string' && this.__e2eUrl.includes('/qr-reservations') && String(this.__e2eMethod).toUpperCase() === 'POST') {
            try { window.__e2eQrRes = JSON.parse(this.responseText); } catch {}
          }
        });
        return origSend.apply(this, args);
      };
    })()`);
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Tạo đặt chỗ QR xác minh')).click()`);
    await waitForText(cdpAlice, 'RESERVED');

    // Zoom in once to test scale reactivity, edit Unicode name
    await cdpAlice.eval(`document.querySelector('button[aria-label="Phóng to"]').click()`);
    await new Promise((r) => setTimeout(r, 350));
    await cdpAlice.eval(`(() => {
      const label = Array.from(document.querySelectorAll('label')).find(l => l.textContent.includes('Tên người dự kiến ký'));
      const inp = label.parentElement.querySelector('input[type="text"]');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      setter.call(inp, 'Nguyễn Văn Ánh — Giám đốc');
      inp.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);

    // Drag stamp box & resize corner via CDP mouse events
    const boxCenter = await cdpAlice.eval(`(() => {
      const el = document.querySelector('[aria-label^="Khung dấu"]');
      const r = el.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2, right: r.right, bottom: r.bottom };
    })()`);
    await cdpAlice.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: boxCenter.x, y: boxCenter.y, button: 'left', clickCount: 1 });
    await cdpAlice.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: boxCenter.x - 50, y: boxCenter.y - 45, button: 'left' });
    await cdpAlice.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: boxCenter.x - 50, y: boxCenter.y - 45, button: 'left', clickCount: 1 });
    await new Promise((r) => setTimeout(r, 150));
    const resizePt = await cdpAlice.eval(`(() => {
      const h = document.querySelector('.cursor-nwse-resize');
      const r = h.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    })()`);
    await cdpAlice.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: resizePt.x, y: resizePt.y, button: 'left', clickCount: 1 });
    await cdpAlice.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: resizePt.x + 28, y: resizePt.y + 18, button: 'left' });
    await cdpAlice.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: resizePt.x + 28, y: resizePt.y + 18, button: 'left', clickCount: 1 });
    await cdpAlice.screenshot('01_visual_editor_dragged.png');

    // Navigate to Page 2 (rotated 90 deg) and place second stamp there
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.disabled === false && b.querySelector('svg.lucide-chevron-right')).click()`);
    await waitForText(cdpAlice, 'Trang 2 / 2');
    await new Promise((r) => setTimeout(r, 700));
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Khung Chuyên nghiệp')).click()`);
    await new Promise((r) => setTimeout(r, 250));
    await cdpAlice.screenshot('02_visual_editor_page2_rotated.png');

    // Finalize stamped PDF -> Version 2
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Xuất PDF có dấu')).click()`);
    await waitForText(cdpAlice, 'Phiên bản 2', 20000);
    await cdpAlice.screenshot('03_stamped_version_created.png');

    // Fetch document + versions + downloaded stamped bytes from Alice's authenticated browser context
    const docMeta = await cdpAlice.eval(`(async () => {
      const docId = location.pathname.split('/').pop();
      const versions = await fetch('/api/v1/documents/' + docId + '/versions', { credentials: 'include' }).then(r => r.json());
      const v2 = versions.find(v => v.version_no === 2);
      const dl = await fetch('/api/v1/documents/' + docId + '/versions/' + v2.id + '/download', { credentials: 'include' });
      const buf = new Uint8Array(await dl.arrayBuffer());
      const digest = await crypto.subtle.digest('SHA-256', buf);
      const hex = Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
      const qr = window.__e2eQrRes;
      window.__e2eStampedPdfB64 = btoa(Array.from(buf, b => String.fromCharCode(b)).join(''));
      return {
        docId,
        v2Id: v2.id,
        v2ShaBackend: v2.file_sha256,
        v2ShaDownloaded: hex,
        v2ByteLength: buf.length,
        qrReservationId: qr?.id,
        reservedUrl: qr?.reserved_url,
        shareToken: qr?.reserved_url?.split('/verify/share/').pop(),
      };
    })()`);
    if (!docMeta.shareToken || !/^[A-Za-z0-9_-]{43}$/.test(docMeta.shareToken)) {
      throw new Error(`Invalid captured shareToken: ${JSON.stringify(docMeta)}`);
    }
    if (docMeta.v2ShaBackend !== docMeta.v2ShaDownloaded) {
      throw new Error(`Downloaded stamped PDF SHA mismatch: ${docMeta.v2ShaBackend} vs ${docMeta.v2ShaDownloaded}`);
    }

    // Check QR verify endpoint before completion -> must return 404
    const qrBeforeRes = await fetch(`http://127.0.0.1:${BACKEND_PORT}/api/v1/verify/share/${docMeta.shareToken}`);
    if (qrBeforeRes.status !== 404) {
      throw new Error(`Expected 404 before completion, got ${qrBeforeRes.status}`);
    }

    // 3. Scenario B: Alice creates Sequential workflow (Alice #1 -> Bob #2) attached to reserved QR, then signs
    await cdpAlice.send('Page.navigate', { url: `http://127.0.0.1:${FRONTEND_PORT}/workflows` });
    await waitForText(cdpAlice, 'Quy trình ký nhiều người');
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Tạo quy trình mới')).click()`);
    await waitForSelector(cdpAlice, 'input[placeholder*="hợp đồng"]');
    await waitForText(cdpAlice, 'Gắn đặt chỗ QR:', 15000);
    await cdpAlice.eval(`(() => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      const titleInp = document.querySelector('input[placeholder*="hợp đồng"]');
      setter.call(titleInp, 'E2E Sequential Contract');
      titleInp.dispatchEvent(new Event('input', { bubbles: true }));
      const emails = document.querySelectorAll('input[type="email"]');
      setter.call(emails[0], 'e2e_alice@cyber.edu'); emails[0].dispatchEvent(new Event('input', { bubbles: true }));
      setter.call(emails[1], 'e2e_bob@cyber.edu'); emails[1].dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await new Promise((r) => setTimeout(r, 200));
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Tạo & Gửi lời mời')).click()`);
    await waitForText(cdpAlice, 'E2E Sequential Contract', 20000);

    // Wait for PDFViewer hash check then Alice signs via WebCrypto
    await waitForEnabledButton(cdpAlice, 'Ký số bằng WebCrypto ngay', 20000);
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Ký số bằng WebCrypto ngay')).click()`);
    await waitForText(cdpAlice, 'Ký số thành công', 20000);
    await waitForText(cdpAlice, '1/2 đã ký', 10000);
    await cdpAlice.screenshot('04_workflow_alice_signed.png');

    // Verify QR is STILL 404 after only 1/2 signed!
    const qrAfterAlice = await fetch(`http://127.0.0.1:${BACKEND_PORT}/api/v1/verify/share/${docMeta.shareToken}`);
    if (qrAfterAlice.status !== 404) {
      throw new Error(`Expected QR 404 after only Alice signed, got ${qrAfterAlice.status}`);
    }

    // 4. Scenario C: Bob logs in with isolated Chrome profile -> views workflow -> signs -> COMPLETED + QR ACTIVE
    await cdpBob.send('Page.navigate', { url: `http://127.0.0.1:${FRONTEND_PORT}/workflows` });
    await waitForText(cdpBob, 'E2E Sequential Contract', 20000);
    await cdpBob.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('E2E Sequential Contract')).click()`);
    await waitForEnabledButton(cdpBob, 'Ký số bằng WebCrypto ngay', 20000);
    await cdpBob.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Ký số bằng WebCrypto ngay')).click()`);
    await waitForText(cdpBob, 'Ký số thành công', 20000);
    await waitForText(cdpBob, '2/2 đã ký', 15000);

    // Trigger Verify button & assert ALL_VALID
    await cdpBob.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Xác minh đa chữ ký')).click()`);
    await waitForText(cdpBob, 'Kết quả xác minh đa chữ ký: ALL_VALID', 15000);
    await cdpBob.screenshot('05_workflow_completed_verified.png');

    // Verify QR URL now returns 200 & renders cleanly in Chrome!
    const qrAfterBob = await fetch(`http://127.0.0.1:${BACKEND_PORT}/api/v1/verify/share/${docMeta.shareToken}`);
    if (qrAfterBob.status !== 200) {
      const diag = await cdpAlice.eval(`(async () => {
        const wfs = await fetch('/api/v1/workflows', { credentials: 'include' }).then(r => r.json());
        const qrs = await fetch('/api/v1/documents/' + ${JSON.stringify(docMeta.docId)} + '/qr-reservations', { credentials: 'include' }).then(r => r.json());
        return { wfs, qrs, body: await (await fetch('/api/v1/verify/share/' + ${JSON.stringify(docMeta.shareToken)})).text() };
      })()`);
      throw new Error(`Expected QR 200 after Bob completed workflow, got ${qrAfterBob.status}: ${JSON.stringify(diag)}`);
    }
    await cdpBob.send('Page.navigate', { url: `http://127.0.0.1:${FRONTEND_PORT}/verify/share/${docMeta.shareToken}` });
    await waitForText(cdpBob, 'e2e_contract.pdf', 15000);
    await new Promise((r) => setTimeout(r, 400));
    await cdpBob.screenshot('06_qr_share_verified.png');

    // Mobile viewport screenshot (390x844)
    await cdpBob.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
    await new Promise((r) => setTimeout(r, 400));
    await cdpBob.screenshot('07_qr_mobile_viewport.png');
    await cdpBob.send('Emulation.clearDeviceMetricsOverride');

    // 5. Scenario D: Export workflow-package-v3.json & verify authentic vs tampered vs dropped-signer + Parallel out-of-order signing
    const pkgAudit = await cdpAlice.eval(`(async () => {
      const wfs = await fetch('/api/v1/workflows', { credentials: 'include' }).then(r => r.json());
      const wf = wfs.find(w => w.title === 'E2E Sequential Contract');
      const pkg = await fetch('/api/v1/workflows/' + wf.id + '/package', { credentials: 'include' }).then(r => r.json());
      const dl = await fetch('/api/v1/documents/' + wf.document_id + '/versions/' + wf.document_version_id + '/download', { credentials: 'include' });
      const pdfBytes = new Uint8Array(await dl.arrayBuffer());

      const check = async (bytes, payload) => {
        const fd = new FormData();
        fd.append('file', new Blob([bytes], { type: 'application/pdf' }), 'contract.pdf');
        fd.append('package_json', JSON.stringify(payload));
        const res = await fetch('/api/v1/workflows/verify-package', { method: 'POST', body: fd });
        return res.json();
      };

      const authentic = await check(pdfBytes, pkg);

      const tamperedPdf = new Uint8Array(pdfBytes);
      tamperedPdf[tamperedPdf.length - 1] = tamperedPdf[tamperedPdf.length - 1] ^ 0xff;
      const docRes = await check(tamperedPdf, pkg);

      const tamperedPolicy = structuredClone(pkg);
      tamperedPolicy.workflow_policy.signing_mode = 'PARALLEL';
      const policyRes = await check(pdfBytes, tamperedPolicy);

      const droppedSigner = structuredClone(pkg);
      droppedSigner.workflow_policy.required_signers = droppedSigner.workflow_policy.required_signers.slice(0, 1);
      droppedSigner.attestations = droppedSigner.attestations.slice(0, 1);
      const droppedRes = await check(pdfBytes, droppedSigner);

      const verif = await fetch('/api/v1/workflows/' + wf.id + '/verify', { credentials: 'include' }).then(r => r.json());
      return {
        wfId: wf.id,
        authenticStatus: authentic.overall_status,
        docTamperStatus: docRes.overall_status,
        policyTamperStatus: policyRes.overall_status,
        droppedSignerStatus: droppedRes.overall_status,
        signerFingerprints: verif.signers.map(s => s.key_fingerprint),
        manifestFingerprints: pkg.attestations.map(a => a.manifest.signer_fingerprint),
      };
    })()`);

    if (pkgAudit.authenticStatus !== 'ALL_VALID') throw new Error(`Expected ALL_VALID, got ${pkgAudit.authenticStatus}`);
    if (pkgAudit.docTamperStatus !== 'INTEGRITY_COMPROMISED') throw new Error(`Expected INTEGRITY_COMPROMISED, got ${pkgAudit.docTamperStatus}`);
    if (pkgAudit.policyTamperStatus !== 'POLICY_TAMPERED') throw new Error(`Expected POLICY_TAMPERED, got ${pkgAudit.policyTamperStatus}`);
    if (!['POLICY_TAMPERED', 'WORKFLOW_INCOMPLETE'].includes(pkgAudit.droppedSignerStatus)) {
      throw new Error(`Expected dropped signer rejection, got ${pkgAudit.droppedSignerStatus}`);
    }
    if (!pkgAudit.signerFingerprints[0] || !pkgAudit.signerFingerprints[1] || pkgAudit.signerFingerprints[0] === pkgAudit.signerFingerprints[1]) {
      throw new Error(`Alice and Bob must have distinct non-empty WebCrypto key fingerprints: ${JSON.stringify(pkgAudit.signerFingerprints)}`);
    }

    // Parallel workflow out-of-order test (upload second doc -> PARALLEL workflow -> Bob signs first!)
    const parallelPdfPath = path.join(TMP_DIR, 'e2e_parallel.pdf');
    createMultiPageRotatedPdf(pythonExe, parallelPdfPath);
    await uploadPdf(cdpAlice, parallelPdfPath);
    await cdpAlice.send('Page.navigate', { url: `http://127.0.0.1:${FRONTEND_PORT}/workflows` });
    await waitForText(cdpAlice, 'Tạo quy trình mới');
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Tạo quy trình mới')).click()`);
    await waitForSelector(cdpAlice, 'input[placeholder*="hợp đồng"]');
    await cdpAlice.eval(`(() => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      const selectSetter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
      const titleInp = document.querySelector('input[placeholder*="hợp đồng"]');
      setter.call(titleInp, 'E2E Parallel Contract');
      titleInp.dispatchEvent(new Event('input', { bubbles: true }));
      const selects = Array.from(document.querySelectorAll('form select'));
      selectSetter.call(selects[0], 'PARALLEL');
      selects[0].dispatchEvent(new Event('change', { bubbles: true }));
      const docOpt = Array.from(selects[1].options).find(o => o.textContent.includes('e2e_parallel.pdf'));
      if (docOpt) { selectSetter.call(selects[1], docOpt.value); selects[1].dispatchEvent(new Event('change', { bubbles: true })); }
      const emails = document.querySelectorAll('input[type="email"]');
      setter.call(emails[0], 'e2e_alice@cyber.edu'); emails[0].dispatchEvent(new Event('input', { bubbles: true }));
      setter.call(emails[1], 'e2e_bob@cyber.edu'); emails[1].dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await new Promise((r) => setTimeout(r, 400));
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Tạo & Gửi lời mời')).click()`);
    await waitForText(cdpAlice, 'E2E Parallel Contract', 20000);

    // Bob (step #2) signs FIRST in parallel mode
    await cdpBob.send('Page.navigate', { url: `http://127.0.0.1:${FRONTEND_PORT}/workflows` });
    await waitForEnabledButton(cdpBob, 'E2E Parallel Contract', 20000);
    await cdpBob.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('E2E Parallel Contract')).click()`);
    await waitForEnabledButton(cdpBob, 'Ký số bằng WebCrypto ngay', 20000);
    await cdpBob.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Ký số bằng WebCrypto ngay')).click()`);
    await waitForText(cdpBob, 'Ký số thành công', 20000);
    await waitForText(cdpBob, '1/2 đã ký', 10000);

    // Then Alice signs second -> COMPLETED
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('E2E Parallel Contract')).click()`);
    await waitForEnabledButton(cdpAlice, 'Ký số bằng WebCrypto ngay', 20000);
    await cdpAlice.eval(`Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Ký số bằng WebCrypto ngay')).click()`);
    await waitForText(cdpAlice, 'Ký số thành công', 20000);
    await waitForText(cdpAlice, 'Song song · 2/2 đã ký', 15000);

    // 6. Visit Redesigned Personal Overview Home (/) and capture live dashboard screenshot
    await cdpAlice.send('Page.navigate', { url: `http://127.0.0.1:${FRONTEND_PORT}/` });
    await waitForText(cdpAlice, 'Tổng quan cá nhân', 15000);
    await waitForText(cdpAlice, 'Biểu đồ hoạt động 7 ngày gần nhất', 15000);
    await new Promise((r) => setTimeout(r, 400));
    await cdpAlice.screenshot('08_personal_home_overview.png');

    console.log(JSON.stringify({
      status: 'CHROME_E2E_SUCCESS',
      stampedPdfSha256: docMeta.v2ShaBackend,
      stampedPdfBytes: docMeta.v2ByteLength,
      qrStatusBeforeWorkflow: qrBeforeRes.status,
      qrStatusAfterAliceOnly: qrAfterAlice.status,
      qrStatusAfterBobCompleted: qrAfterBob.status,
      pkgAudit,
      screenshotsDir: QA_DIR,
    }, null, 2));
  } finally {
    const killTree = (p) => {
      if (!p || !p.pid) return;
      try { execFileSync('taskkill', ['/F', '/T', '/PID', String(p.pid)], { stdio: 'ignore' }); } catch {}
      try { p.kill('SIGKILL'); } catch {}
    };
    if (aliceBrowser) { aliceBrowser.cdp.close(); killTree(aliceBrowser.proc); }
    if (bobBrowser) { bobBrowser.cdp.close(); killTree(bobBrowser.proc); }
    killTree(frontend);
    killTree(backend);
    try { fs.unlinkSync(viteCfgPath); } catch {}
    try { fs.rmSync(TMP_DIR, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(STORAGE_PATH, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error('CHROME_E2E_FAILED:', err);
  process.exit(1);
});
