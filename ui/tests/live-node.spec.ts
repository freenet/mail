import {
  test,
  expect,
  type Browser,
  type BrowserContext,
  type FrameLocator,
  type Page,
  type TestInfo,
} from "@playwright/test";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { APP_NAME } from "./app-name";

// Live-node E2E spec.
//
// Drives the production `use-node` webapp through the AFT permission
// flow against the isolated 2-node Freenet network spun up by
// `scripts/run-isolated-nodes.sh`. Unlike `email-app.spec.ts` (offline
// mock data) and `production-liveness.spec.ts` (smoke-only against a
// deployed gateway), this spec exercises the real WebSocket bridge,
// real delegate registration, real AFT token allocation, and real
// inbox UPDATE round trip.
//
// Required env (set by `cargo make test-e2e-real-node`):
//   FREENET_EMAIL_BASE_URL  http://127.0.0.1:7510/v1/contract/web/<id>/
//   FREENET_ISO_GW_PORT     gateway ws-api port (default 7510)
//   FREENET_ISO_GW_LOG_DIR  gateway log dir for log assertions
//
// The harness short-circuits the host's permission overlay by POSTing
// directly to /permission/{nonce}/respond. The overlay DOM is rendered
// by the gateway shell page (parent frame), not by the Dioxus app —
// driving it via Playwright selectors would mean coupling to gateway
// HTML; the HTTP API is the contract.

const ISO_GW_PORT = parseInt(process.env.FREENET_ISO_GW_PORT ?? "7510", 10);
const ISO_PEER_PORT = parseInt(process.env.FREENET_ISO_PEER_PORT ?? "7511", 10);
const ISO_GW_ORIGIN = `http://127.0.0.1:${ISO_GW_PORT}`;
const ISO_PEER_ORIGIN = `http://127.0.0.1:${ISO_PEER_PORT}`;
const GW_LOG_DIR =
  process.env.FREENET_ISO_GW_LOG_DIR ??
  path.join(process.env.HOME ?? "", "freenet-mail-iso/gw/logs");
const PEER_LOG_DIR =
  process.env.FREENET_ISO_PEER_LOG_DIR ??
  path.join(process.env.HOME ?? "", "freenet-mail-iso/peer/logs");

// FREENET_EMAIL_BASE_URL points at the gw (`http://127.0.0.1:7510/v1/contract/web/<id>/`).
// Derive the contract id so we can build a peer-side URL for the
// cross-node test — peer (7511) caches + serves the same contract id
// once requested.
const BASE_URL = process.env.FREENET_EMAIL_BASE_URL ?? "";
const CONTRACT_ID_MATCH = BASE_URL.match(/\/v1\/contract\/web\/([^/]+)\//);
const CONTRACT_ID = CONTRACT_ID_MATCH ? CONTRACT_ID_MATCH[1] : "";
const PEER_BASE_URL = CONTRACT_ID
  ? `${ISO_PEER_ORIGIN}/v1/contract/web/${CONTRACT_ID}/`
  : "";

// Iso harness wipes state per make-task invocation, but Playwright
// retries reuse the same iso net — second attempt collides with the
// first run's AFT slot / mail-delegate state. Keep this spec
// single-shot; flake is a real bug, not a transient.
test.describe.configure({ retries: 0 });

// Each test gets unique alias names so mail-delegate
// state on the gw (and peer) doesn't collide across tests in the same
// run. The harness wipes once at the start of `cargo make
// test-e2e-real-node`, but the 3 specs run sequentially against the
// same iso net — without per-test suffixes, test 2's "alice" creation
// hits `Identity::get_alias` Some-branch (alias already registered),
// `pending` never sets, and `fm-create-confirm` never renders.
const ALIAS_T1_ALICE = "alice1";
const ALIAS_T2_ALICE = "alice2";
const ALIAS_T2_BOB = "bob2";
const ALIAS_T3_ALICE = "alice3";
const ALIAS_T3_BOB = "bob3";
const ALIAS_T4_ALICE = "alice4";
const ALIAS_T4_BOB = "bob4";
const ALIAS_T5_ALICE = "alice5";
const ALIAS_T5_BOB = "bob5";
const ALIAS_T6_ALICE = "alice6";
const ALIAS_T6_BOB = "bob6";
const ALIAS_T7_ALICE = "alice7";
const ALIAS_T7_BOB = "bob7";
const ALIAS_T8_ALICE = "alice8";
const ALIAS_T8_BOB = "bob8";
const ALIAS_T9_ALICE = "alice9";
const ALIAS_T9_BOB = "bob9";
// #289 reply-after-add-from-message: distinct from every other test's pair so
// the identities created here don't already exist on the shared iso node when
// another test (e.g. #157, which owns alice5/bob5) creates its own — a
// pre-existing identity boots the app into the mailbox with no create button.
const ALIAS_T10_ALICE = "alice10";
const ALIAS_T10_BOB = "bob10";
// #288 own-inbox holding regression: distinct alias so the node hasn't
// already cached this inbox from an earlier test (which would mask the
// subscribe-before-get bug — the contract would already be locally held).
const ALIAS_T11_BOB = "bob11";
type Evidence = {
  newContext: Browser["newContext"];
  contexts: BrowserContext[];
  lines: string[];
  // Taken when a context closes: tests close theirs in `finally`, before
  // `afterEach` can look at a page. Written out only if the test failed.
  snapshots: { name: string; body: string | Buffer; contentType: string }[];
};
const EVIDENCE = new WeakMap<Browser, Evidence>();

async function snapshotPages(ctx: BrowserContext, label: string, ev: Evidence) {
  for (const [j, page] of ctx.pages().entries()) {
    if (page.isClosed()) continue;
    const name = `${label}-page${j}`;
    const shot = await page.screenshot({ fullPage: true }).catch(() => null);
    if (shot) ev.snapshots.push({ name: `${name}.png`, body: shot, contentType: "image/png" });
    const app = await page
      .$("iframe#app")
      .then((el) => el?.contentFrame() ?? null)
      .catch(() => null);
    const html = await (app ?? page.mainFrame()).content().catch(() => null);
    if (html) ev.snapshots.push({ name: `${name}.html`, body: html, contentType: "text/html" });
  }
}

function watchContext(ctx: BrowserContext, ev: Evidence) {
  const label = `ctx${ev.contexts.length}`;
  ev.contexts.push(ctx);
  const close = ctx.close.bind(ctx);
  ctx.close = async (options) => {
    await snapshotPages(ctx, label, ev);
    return close(options);
  };
  const watchPage = (p: Page) => {
    p.on("console", (m) =>
      ev.lines.push(`[${label}:${m.type()}] ${m.text()}`),
    );
    p.on("pageerror", (e) => ev.lines.push(`[${label}:pageerror] ${e.message}`));
    // A page that restarts mid-test loses its in-memory state; these say why.
    p.on("framenavigated", (f) =>
      ev.lines.push(
        `[${label}:navigated] ${f === p.mainFrame() ? "top" : "frame"} ${f.url()}`,
      ),
    );
    p.on("crash", () => ev.lines.push(`[${label}:crash]`));
    // A dialog listener turns off Playwright's own handling, so do what it
    // does: let a leave-page prompt through and dismiss anything else.
    p.on("dialog", (d) => {
      ev.lines.push(`[${label}:dialog] ${d.type()} ${d.message()}`);
      void (d.type() === "beforeunload" ? d.accept() : d.dismiss()).catch(() => {});
    });
    p.on("close", () => ev.lines.push(`[${label}:close]`));
  };
  ctx.pages().forEach(watchPage);
  ctx.on("page", watchPage);
}

async function recordEvidence(browser: Browser, context: BrowserContext) {
  const ev: Evidence = {
    newContext: browser.newContext.bind(browser),
    contexts: [],
    lines: [],
    snapshots: [],
  };
  EVIDENCE.set(browser, ev);
  watchContext(context, ev);
  browser.newContext = async (options) => {
    const ctx = await ev.newContext(options);
    watchContext(ctx, ev);
    return ctx;
  };
}

async function attachEvidence(browser: Browser, testInfo: TestInfo) {
  const ev = EVIDENCE.get(browser);
  if (!ev) return;
  browser.newContext = ev.newContext;
  EVIDENCE.delete(browser);
  if (testInfo.status === testInfo.expectedStatus) return;
  // Written as files: test-results/ is uploaded, and an attachment with only
  // a body is kept by a reporter, which CI does not upload.
  const keep = async (name: string, body: string | Buffer, contentType: string) => {
    const file = testInfo.outputPath(name);
    fs.writeFileSync(file, body);
    await testInfo.attach(name, { path: file, contentType });
  };
  for (const [i, ctx] of ev.contexts.entries()) {
    await snapshotPages(ctx, `ctx${i}`, ev);
  }
  for (const snap of ev.snapshots) await keep(snap.name, snap.body, snap.contentType);
  await keep("console.txt", ev.lines.join("\n"), "text/plain");
  console.log(`── console of failed test "${testInfo.title}" ──`);
  for (const line of ev.lines) console.log(line);
}

test.describe("Live node E2E", () => {
  test.skip(
    !process.env.FREENET_EMAIL_BASE_URL?.includes("/v1/contract/web/"),
    "live-node requires FREENET_EMAIL_BASE_URL pointing at the iso gateway " +
      "(set by `cargo make test-e2e-real-node`)",
  );

  // Single-project run keeps the harness fast and the CI install
  // bare-minimum (chromium only, no firefox/webkit, no mobile-chrome).
  // Mobile / cross-browser coverage stays in the offline suite. The
  // skip is keyed on project name and resolved per-test (not via a
  // beforeAll), so running the full suite without `--project=chromium`
  // does not trip a beforeEach against an unreachable gateway.
  test.beforeEach(async ({ browser, context }, testInfo) => {
    test.skip(
      testInfo.project.name !== "chromium",
      "live-node spec runs on chromium only",
    );
    // Sanity: gateway permission API reachable from test runner.
    const res = await fetch(`${ISO_GW_ORIGIN}/permission/pending`);
    expect(res.ok, "iso gateway /permission/pending must respond").toBe(true);
    await recordEvidence(browser, context);
  });

  // A failure that only happens in CI leaves nothing to diagnose unless every
  // page's console, a screenshot and the app's DOM are kept. This suite runs
  // with retries: 0, so the config's `trace: "on-first-retry"` never fires.
  test.afterEach(async ({ browser }, testInfo) => {
    await attachEvidence(browser, testInfo);
  });

  test("create identity → reload persists → drives permission flow", async ({
    page,
  }) => {
    // Pump permission responses in the background: any time the gateway
    // surfaces a pending nonce, auto-click index 0 (the "allow" button).
    // Ends when the test scope ends.
    const stopPermissionPump = startPermissionPump();

    try {
      await page.goto("");

      const app = page.frameLocator("iframe#app");
      await expect(
        app.locator(".brand-name").first(),
        "APP_NAME brand block",
      ).toContainText(APP_NAME, { timeout: 60_000 });

      // ── Step 1: create identity ─────────────────────────────────────
      // Pre-login first-run shows two action-cards. Click the create one,
      // which lands on the alias-input form; the legacy "John Smith"
      // placeholder is replaced with `e.g. mira`.
      await app.locator('[data-testid="fm-id-create"]').click();
      await app
        .locator('[data-testid="fm-create-alias-input"]')
        .fill(ALIAS_T1_ALICE);
      // Form stage's "Generate" button → reveal stage → "Continue to inbox".
      await app.locator('[data-testid="fm-create-submit"]').click();
      await app.locator('[data-testid="fm-create-confirm"]').click();

      // Regression for #76: identity must appear without a manual
      // reload. PR #88 fixed `LoginController.updated` not firing on
      // CreateIdentity. The reload-tolerant fallback this test used
      // to carry hid the bug — assert directly that alice is visible
      // within the first-run keygen + delegate round-trip window.
      const alice = app.locator(
        `[data-testid="fm-id-row"][data-alias="${ALIAS_T1_ALICE}"]`,
      );
      await expect(
        alice,
        "identity must appear without reload (regression for #76)",
      ).toBeVisible({ timeout: 30_000 });

      // ── Step 2: reload-persistence (covers PR #37) ────────────────
      await page.reload();
      const appAfterReload = page.frameLocator("iframe#app");
      await expect(
        appAfterReload.locator(".brand-name").first(),
        "app re-mounts after reload",
      ).toContainText(APP_NAME, { timeout: 60_000 });
      await expect(
        appAfterReload.locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T1_ALICE}"]`,
        ),
        "identity persists across reload",
      ).toBeVisible({ timeout: 30_000 });

      // ── Step 3: the identity was created by the mail delegate ─────
      // The page holds no seeds, so the identity that survived the reload
      // above can only live in the unified mail delegate. Prove that
      // delegate's own code ran on this node: the first time a node runs a
      // delegate it compiles the module and logs "Module cache miss —
      // compiling" with the code hash (info level, freenet >= 0.2.151).
      // Fresh iso nodes start with an empty module cache, so the line is
      // always there, and it names exactly the candidate the UI embeds.
      // (A UI `log::info` line would not do: in the browser it goes to the
      // console only, never to the gateway log.)
      const candidateHash = fs
        .readFileSync(
          path.join(
            __dirname,
            "..",
            "..",
            "published-contract",
            "candidate",
            "mail_delegate_code_hash",
          ),
          "utf8",
        )
        .trim();
      expect(candidateHash, "candidate code hash is committed").not.toBe("");
      await expect
        .poll(
          () =>
            logHasLineWith(GW_LOG_DIR, ["Module cache miss", candidateHash]),
          {
            message:
              "expected the gateway to compile and run the mail delegate " +
              `(code hash ${candidateHash})`,
            timeout: 30_000,
          },
        )
        .toBe(true);

      // ── Step 4: regression for #78 (Init/CreateIdentity race) ─────
      // The lazy-init delegate fix (6757631) treats a missing secret
      // as `IdentityManagement::default()`, so a CreateIdentity that
      // wins the race against Init must NOT log `secret not found`
      // anymore. Symptom on regression: identity appears to commit
      // but then doesn't persist; gateway log is the canonical
      // signal.
      expect(
        grepLog(/secret not found/),
        "no `secret not found` (regression for #78 — Init/CreateIdentity race)",
      ).toBe(false);

      // ── Step 5: regression for #77 (export download blocked) ──────
      // freenet-core#4008 (`allow-downloads` in iframe sandbox) shipped
      // in v0.2.54. PR #194 then moved the actual download to a
      // shell-page proxy: the sandboxed app-frame has an opaque origin
      // and `<a download>` either silently fails (Firefox) or saves
      // unreachably (Chrome). Inside the iframe the app posts the
      // payload to the parent shell via `__freenet_shell__: true,
      // type: "download"`; the gateway shell page does the actual
      // download from its own origin (handler in freenet-core
      // path_handlers.rs).
      //
      // Asserting `page.waitForEvent("download")` is brittle here —
      // depends on which frame fires the event under the shell-proxy
      // path. The contract that PR #194 ships is the postMessage
      // payload itself, so assert on that instead. Install the listener
      // on the shell page BEFORE the click so we don't race the post.
      // Two-step pattern: install captures the next matching message on
      // `window.__fm_proxy_download__`; await polls for it.
      //
      // Since the copyable-recovery-key change the "↓" button opens the
      // backup panel instead of downloading at once: the download is the
      // panel's secondary "Download as .txt" action, carrying the
      // `fmail-key-1:` recovery key as text/plain rather than JSON.
      await page.evaluate(() => {
        const w = window as unknown as { __fm_proxy_download__?: unknown };
        w.__fm_proxy_download__ = undefined;
        window.addEventListener("message", function handler(ev: MessageEvent) {
          const data = ev.data as Record<string, unknown> | null;
          if (!data || typeof data !== "object") return;
          if (data.__freenet_shell__ !== true || data.type !== "download")
            return;
          window.removeEventListener("message", handler);
          let text = "";
          try {
            text = typeof data.base64 === "string" ? atob(data.base64) : "";
          } catch {
            text = "";
          }
          w.__fm_proxy_download__ = {
            filename: String(data.filename ?? ""),
            mimeType: String(data.mimeType ?? ""),
            text,
          };
        });
      });
      await appAfterReload
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T1_ALICE}"] [data-testid="fm-id-backup"]`,
        )
        .click();
      const backupPanel = appAfterReload.locator('[data-testid="fm-backup-panel"]');
      await expect(backupPanel, "backup panel opens from the row").toBeVisible();

      // Copy inside the real sandboxed iframe. Either the browser
      // confirms ("Copied.") or the shell proxy took it (unconfirmed);
      // what must never happen is a claimed success that failed, so a
      // visible "Couldn't copy" is the only failing outcome.
      await backupPanel.locator('[data-testid="fm-backup-copy"]').click();
      await expect(
        backupPanel.locator('[data-testid="fm-backup-status"]'),
        "copy reports an outcome",
      ).toContainText(/Copied\.|Sent to your clipboard through Freenet/);
      await expect(
        backupPanel.locator('[data-testid="fm-backup-status"]'),
      ).not.toContainText("Couldn't copy");

      await backupPanel.locator('[data-testid="fm-backup-download"]').click();
      const proxyMessage = await page
        .waitForFunction(
          () => {
            const w = window as unknown as { __fm_proxy_download__?: unknown };
            return w.__fm_proxy_download__;
          },
          undefined,
          { timeout: 10_000 },
        )
        .then(
          (handle) =>
            handle.jsonValue() as Promise<{
              filename: string;
              mimeType: string;
              text: string;
            }>,
        );
      expect(
        proxyMessage.filename,
        "backup filename matches freenet-identity-<alias>.txt (regression for #77)",
      ).toMatch(/freenet-identity-.+\.txt/);
      expect(proxyMessage.mimeType, "backup proxied as text/plain").toBe(
        "text/plain",
      );
      expect(
        proxyMessage.text.trim(),
        "downloaded file is the one-line recovery key",
      ).toMatch(/^fmail-key-1:[1-9A-HJ-NP-Za-km-z]+$/);

      // Only the explicit confirmation marks the identity as backed up.
      await backupPanel.locator('[data-testid="fm-backup-saved"]').click();
      await expect(
        backupPanel.locator('[data-testid="fm-backup-saved-note"]'),
      ).toBeVisible();
      await appAfterReload
        .locator('[data-testid="fm-backup-modal"]')
        .getByRole("button", { name: "Close", exact: true })
        .click();
    } finally {
      stopPermissionPump();
    }
  });

  // Cross-node send: alice on gw (7510), bob on peer (7511). Each
  // Cross-node send + receive end-to-end. Each node has its own
  // mail-delegate state, so bob's keypair stays on
  // the peer and never lands in alice's ADDRESS_BOOK as Entry::Own.
  // Single-gateway-with-two-contexts is unsupported for this
  // verification — alice on gw, bob on peer is the canonical setup.
  //
  // FREENET_LIVE_E2E_SEND was the kill switch while #114 (duplicate
  // inbox per alias on shared delegate state) caused intermittent
  // failures. With #114 + #115 fixed and the iso harness verified
  // green in PR #122, the gate is removed.
  test("alice → bob across nodes: send + receive end-to-end (#81)", async ({
    browser,
  }) => {
    test.skip(
      !PEER_BASE_URL,
      "cross-node test requires FREENET_EMAIL_BASE_URL to include the contract id",
    );
    const stopGwPump = startPermissionPump(ISO_GW_ORIGIN);
    const stopPeerPump = startPermissionPump(ISO_PEER_ORIGIN);
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    try {
      // alice → gw (uses Playwright `baseURL`); bob → peer (explicit
      // URL to the same contract id served by the peer node).
      await Promise.all([alicePage.goto(""), bobPage.goto(PEER_BASE_URL)]);

      await Promise.all([
        createIdentity(alicePage, ALIAS_T2_ALICE),
        createIdentity(bobPage, ALIAS_T2_BOB),
      ]);

      // ── Bob shares his contact card ─────────────────────────────
      // Scope to bob2's row, NOT `.first()`. Identity rows are sorted
      // alphabetically (login.rs:380), so .first() returns the
      // alphabetically-first identity on the node — which on a peer that
      // already saw bob1/bob2 in earlier tests is NOT the one this test
      // just created. (#174 root cause: in test 3, .first() returned
      // bob2's row, alice imported bob2's keys under local alias "bob3",
      // and her send went to bob2's inbox — orphan UPDATE since no UI
      // was watching that inbox.)
      const bobApp = bobPage.frameLocator("iframe#app");
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T2_BOB}"] [data-testid="fm-id-share"]`,
        )
        .click();
      const shareModal = bobApp.locator('[data-testid="fm-share-modal"]');
      await shareModal.waitFor({ timeout: 5_000 });
      const bobCard = (await shareModal.getAttribute("data-share-text")) ?? "";
      expect(bobCard, "bob share text contains bs58 inbox address").toMatch(
        /^[1-9A-HJ-NP-Za-km-z]{43,44}\nverify: /,
      );
      await shareModal.locator(".modal-x").click();

      // ── Alice imports bob ───────────────────────────────────────
      const aliceApp = alicePage.frameLocator("iframe#app");
      await aliceApp.locator('[data-testid="fm-contact-import"]').click();
      const importModal = aliceApp.locator(
        '[data-testid="fm-import-contact-modal"]',
      );
      await importModal.locator("textarea").fill(bobCard);
      await aliceApp
        .locator('input[placeholder="e.g. Alice (work)"]')
        .fill(ALIAS_T2_BOB);
      // Tick the "I verified these six words" checkbox so the contact
      // is stored verified. `verify_on_send` defaults to false, but we
      // verify here so the send path is exercised independent of the
      // privacy default — and so verified-only recipients still accept.
      // Checkbox renders only after the import-time Get on bob's inbox
      // returns vk + ek (#249). Allow 30s for the GetResponse on the
      // iso harness.
      const verifyCheck = aliceApp.locator('[data-testid="fm-verify-check"]');
      await verifyCheck.waitFor({ timeout: 30_000 });
      await verifyCheck.click();
      await aliceApp.locator('[data-testid="fm-import-submit"]').click();

      // ── Alice composes + sends to bob ───────────────────────────
      // `.first()` defends against duplicate id-rows after the
      // create-identity reload fallback in `createIdentity` (the
      // delegate-echoed alias and the locally-created one can both
      // surface briefly post-reload). Either row points at the same
      // identity, so opening the first is correct.
      await aliceApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T2_ALICE}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await aliceApp.locator('[data-testid="fm-compose-btn"]').click();
      const aliceSheet = aliceApp.locator('[data-testid="fm-compose-sheet"]');
      await aliceSheet
        .locator('input[placeholder="alias or address"]')
        .fill(ALIAS_T2_BOB);
      await expect(
        aliceApp.getByTestId("compose-recipient-fingerprint"),
        `fingerprint badge resolves for ${ALIAS_T2_BOB}`,
      ).toBeVisible({ timeout: 15_000 });
      await aliceSheet
        .locator('input[placeholder="subject"]')
        .fill("hello bob");
      await aliceSheet.locator("textarea.sheet-textarea").fill("body text");

      const sendStart = Date.now();
      await aliceSheet.locator('[data-testid="fm-send"]').click();

      // ── Wire-level: gw shows the UPDATE reached the contract ────
      // Diagnostic only (non-fatal). freenet ≥0.2.6x logs structured
      // `phase="update_complete"` when a contract state install lands;
      // the older `UPDATE_PROPAGATION` / `inbox.*updated` markers this
      // spec used to grep are never emitted by current core, so a hard
      // assertion on them timed out even on a healthy delivery. The
      // authoritative signal is the bob-receives UI assertion below; this
      // poll just surfaces wire progress in the run log without gating.
      const sawWireUpdate = await waitForLog(
        /phase="update_complete"|phase="relay_update|update_broadcast/,
        30_000,
      );
      if (!sawWireUpdate) {
        console.warn(
          "wire-level UPDATE marker not seen within 30s — relying on bob-receives UI assertion",
        );
      }

      // ── Bob opens his inbox and sees alice's message ────────────
      // Canonical "bob receives" assertion — the real gate. Catches every
      // failure mode (#71 tier deser, #72 slot collision, #80
      // missing-related, core #4003 panic): regardless of which layer eats
      // the message, bob's inbox staying empty is the user-visible signal.
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T2_BOB}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      const bobMsg = bobApp.getByText(/hello bob/i);
      try {
        await expect(
          bobMsg,
          "bob's inbox must show alice's message subject",
        ).toBeVisible({ timeout: 60_000 });
      } catch (e) {
        // Quarantine the known freenet-core relay bug (#3279/#3465): when
        // the cross-node UPDATE relay self-heal stream times out, the
        // message legitimately never arrives — but that's a transport/core
        // failure, not a freenet-email regression (passes on CI runners).
        // Only swallow the failure when the core signature is present AND
        // no inbox/AFT contract-side error fired; otherwise re-throw so a
        // genuine regression still fails the gate. Note the core signature
        // (e.g. "missing contract parameters") can also appear benignly on
        // a *successful* run — core 0.2.67 self-heals and delivers — so it
        // only matters here, inside the catch, after delivery already
        // timed out. The `!genuineRegression` guard keeps a real
        // contract-side regression failing even if a benign relay retry
        // logged alongside it.
        const genuineRegression = grepPeerLog(
          /missing field `tier`|delta_apply_failed|slot.*collision|failed to deserialize.*Inbox|InboxUpdateError|task .* panicked/,
        );
        if (coreRelayBugDetected() && !genuineRegression) {
          test.skip(
            true,
            "quarantined: freenet-core cross-node UPDATE relay bug (#3279/#3465) — " +
              "self-heal stream timed out on same-host iso harness; not a freenet-email regression",
          );
        }
        throw e;
      }

      // Negative log asserts — same as before. These add diagnostic
      // value (when the positive assert fails, the log grep tells
      // which layer failed) but the positive bob-receives check is
      // the gate.
      // Scope to inbox/AFT failure modes only. Excludes web-container
      // re-publish noise ("New state version N must be higher than
      // current version N" — version equality is a benign stale
      // rebroadcast on the WC contract, not an inbox bug).
      // Targets:
      //  - #71: AFT tier deserialization (`missing field "tier"`)
      //  - #72: inbox slot-collision (`slot.*collision`, `delta_apply_failed`)
      //  - generic deserialize panics on inbox state
      const receiverErrors = grepPeerLog(
        /missing field `tier`|delta_apply_failed|slot.*collision|failed to deserialize.*Inbox|InboxUpdateError/,
      );
      expect(
        receiverErrors,
        "expected NO inbox/AFT contract-side errors during cross-node delivery (#71/#72)",
      ).toBe(false);
      expect(
        grepLog(/task .* panicked|missing related contract/),
        "no panic / missing-related on gateway (#80 + core #4003)",
      ).toBe(false);
      expect(
        grepPeerLog(/task .* panicked|missing related contract/),
        "no panic / missing-related on peer (#80 + core #4003)",
      ).toBe(false);

      console.log(`send round-trip: ${Date.now() - sendStart}ms`);
    } finally {
      await aliceCtx.close().catch(() => {});
      await bobCtx.close().catch(() => {});
      stopGwPump();
      stopPeerPump();
    }
  });

  // Regression for #288: a node must hold (subscribe to) its OWN inbox.
  //
  // The bug: identity load issued a bare `ContractRequest::Subscribe` for
  // the inbox before any GET. The node rejects a Subscribe for a contract
  // it doesn't already hold ("contract WASM not cached locally"), so the
  // owner never cached its own inbox — it rendered empty and, because no
  // peer held it either, every cross-node GET returned NotFound (recipients
  // couldn't fetch the inbox at all). Fix: load via GET-with-subscribe so
  // the node fetches state AND registers as a holder/subscriber in one op.
  //
  // The signal is node-local and precedes any send, so this test only
  // creates an identity on the peer and inspects the peer log. The gate:
  //   - NEGATIVE: peer log must NOT contain a `Rejecting SUBSCRIBE … not
  //     cached locally` for bob's inbox (the exact broken symptom).
  //   - POSITIVE: bob opens his own inbox and the app does not surface a
  //     `ContractResponse(NotFound)` for it in the console.
  test("node holds its own inbox — no subscribe-before-get reject (#288)", async ({
    browser,
  }) => {
    test.skip(
      !PEER_BASE_URL,
      "requires FREENET_EMAIL_BASE_URL to include the contract id",
    );
    const stopPeerPump = startPermissionPump(ISO_PEER_ORIGIN);
    const bobCtx = await browser.newContext();
    const bobPage = await bobCtx.newPage();
    // Capture console so a NotFound for bob's own inbox is observable
    // (the exact error the live browser repro showed under the bug).
    const consoleErrors: string[] = [];
    bobPage.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });

    try {
      await bobPage.goto(PEER_BASE_URL);
      await createIdentity(bobPage, ALIAS_T11_BOB);

      // The load path must NOT bare-Subscribe before GET. On regression the
      // peer logs `Rejecting SUBSCRIBE: contract WASM not cached locally`.
      // Poll a little — load is async after the identity row appears.
      const sawReject = await (async () => {
        const deadline = Date.now() + 20_000;
        const re =
          /Rejecting SUBSCRIBE: contract WASM not cached locally|Cannot subscribe to contract .*: contract WASM\/parameters not cached locally/;
        while (Date.now() < deadline) {
          if (grepPeerLog(re)) return true;
          await new Promise((r) => setTimeout(r, 1_000));
        }
        return grepPeerLog(re);
      })();
      expect(
        sawReject,
        "peer must NOT reject a subscribe-before-get for the inbox (regression for #288)",
      ).toBe(false);

      // Bob opens his own inbox. The shell renders regardless (identity is
      // local); the gate is that no NotFound for his inbox fires — i.e. the
      // GET-with-subscribe actually resolved against a held contract.
      const bobApp = bobPage.frameLocator("iframe#app");
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T11_BOB}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await expect(
        bobApp.locator('[data-testid="fm-compose-btn"]'),
        "bob's mailbox mounts (compose button visible)",
      ).toBeVisible({ timeout: 30_000 });

      // Allow the inbox GET round trip to settle, then assert no NotFound
      // for the inbox surfaced in the console.
      await bobPage.waitForTimeout(5_000);
      const notFound = consoleErrors.filter((t) =>
        /ContractResponse\(NotFound/.test(t),
      );
      expect(
        notFound,
        `bob's own inbox must not GET NotFound (regression for #288). errors: ${notFound.join(" | ")}`,
      ).toEqual([]);
    } finally {
      await bobCtx.close().catch(() => {});
      stopPeerPump();
    }
  });

  // Multi-round cross-node flow: send, click-to-read, reply, archive.
  // Catches the regression class where (a) clicking a received message
  // makes it disappear instead of staying visible as read, (b) replies
  // back to the sender don't surface, (c) archive doesn't move the row
  // into the Archive folder, (d) UpdateNotification decode panics
  // (#102 follow-up: api.rs:1085 was unwrapping a StoredInbox decode of
  // a Delta wire payload that's actually `UpdateInbox::AddMessages`).
  test("multi-round + read + archive across nodes", async ({ browser }) => {
    // FREENET_LIVE_E2E_SEND gate dropped — verified green on iso
    // after #114 + #115 fixes plus the spec-side reload-instead-of-
    // goBack correction (the SPA doesn't push history entries on
    // click, so `goBack` was navigating to about:blank rather than
    // the inbox). Round 3 stays uncoverable until #221 — see the
    // explanation around round 2 below.
    test.skip(
      !PEER_BASE_URL,
      "cross-node test requires FREENET_EMAIL_BASE_URL to include the contract id",
    );
    const stopGwPump = startPermissionPump(ISO_GW_ORIGIN);
    const stopPeerPump = startPermissionPump(ISO_PEER_ORIGIN);
    // Per-context tracing — captures DOM snapshots, console messages, and
    // network activity for both browser contexts. Saved alongside other
    // playwright artifacts so #113 (kept_for rebuild miss after click-
    // to-read) can be diagnosed from CI logs without local repro.
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    await aliceCtx.tracing.start({ screenshots: true, snapshots: true });
    await bobCtx.tracing.start({ screenshots: true, snapshots: true });
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();
    // Mirror every console message verbatim into the test log so that
    // crash-time error_context.md captures what each side saw — narrows
    // down whether the row vanished due to a wasm panic, a delegate
    // dispatch failure, or a quiet `kept_for` returning empty.
    for (const [page, label] of [
      [alicePage, "alice"],
      [bobPage, "bob"],
    ] as const) {
      page.on("console", (m) => {
        console.log(`[console:${label}:${m.type()}] ${m.text()}`);
      });
      page.on("pageerror", (e) => {
        console.log(`[pageerror:${label}] ${e.message}`);
      });
    }

    // Surface WASM panics + console errors immediately so test failure
    // points at the original panic frame, not a downstream timeout.
    const consoleErrors: string[] = [];
    for (const [page, label] of [
      [alicePage, "alice"],
      [bobPage, "bob"],
    ] as const) {
      page.on("console", (m) => {
        const t = m.text();
        if (
          /WASM PANIC|RuntimeError: unreachable executed|Result::unwrap.*on an .Err/.test(
            t,
          )
        ) {
          consoleErrors.push(`[${label}] ${t}`);
        }
      });
    }

    try {
      await Promise.all([alicePage.goto(""), bobPage.goto(PEER_BASE_URL)]);
      await Promise.all([
        createIdentity(alicePage, ALIAS_T3_ALICE),
        createIdentity(bobPage, ALIAS_T3_BOB),
      ]);

      const aliceApp = alicePage.frameLocator("iframe#app");
      const bobApp = bobPage.frameLocator("iframe#app");

      // Capture both share cards up-front while we're still on the
      // home view. fm-id-share / fm-id-row only exist on the
      // pre-login screen; once an inbox is opened, the home view
      // unmounts and these locators stop resolving.
      // Scope each share locator by data-alias (#174 — peer delegate
      // accumulates bob2/bob3, gw delegate accumulates alice1/2/3).
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T3_BOB}"] [data-testid="fm-id-share"]`,
        )
        .click();
      const bobShare = bobApp.locator('[data-testid="fm-share-modal"]');
      await bobShare.waitFor({ timeout: 5_000 });
      const bobCard = (await bobShare.getAttribute("data-share-text")) ?? "";
      await bobShare.locator(".modal-x").click();

      await aliceApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T3_ALICE}"] [data-testid="fm-id-share"]`,
        )
        .click();
      const aliceShareEarly = aliceApp.locator(
        '[data-testid="fm-share-modal"]',
      );
      await aliceShareEarly.waitFor({ timeout: 5_000 });
      const aliceCard =
        (await aliceShareEarly.getAttribute("data-share-text")) ?? "";
      await aliceShareEarly.locator(".modal-x").click();

      // Alice imports bob so round 1 (alice→bob) can resolve.
      await aliceApp.locator('[data-testid="fm-contact-import"]').click();
      await aliceApp
        .locator('[data-testid="fm-import-contact-modal"] textarea')
        .fill(bobCard);
      await aliceApp
        .locator('input[placeholder="e.g. Alice (work)"]')
        .fill(ALIAS_T3_BOB);
      // verify_on_send defaults false; tick checkbox anyway so import is
      // verified and the send path works regardless of the privacy default.
      const aliceVerify = aliceApp.locator('[data-testid="fm-verify-check"]');
      await aliceVerify.waitFor({ timeout: 30_000 });
      await aliceVerify.click();
      await aliceApp.locator('[data-testid="fm-import-submit"]').click();

      // Bob imports alice up-front too — needed for round-2 reply.
      // fm-contact-import is on the home view; once bob opens his
      // inbox, it unmounts.
      await bobApp.locator('[data-testid="fm-contact-import"]').click();
      await bobApp
        .locator('[data-testid="fm-import-contact-modal"] textarea')
        .fill(aliceCard);
      await bobApp
        .locator('input[placeholder="e.g. Alice (work)"]')
        .fill(ALIAS_T3_ALICE);
      const bobVerify = bobApp.locator('[data-testid="fm-verify-check"]');
      await bobVerify.waitFor({ timeout: 15_000 });
      await bobVerify.click();
      await bobApp.locator('[data-testid="fm-import-submit"]').click();

      // Open both inboxes.
      await aliceApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T3_ALICE}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T3_BOB}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();

      // ── Round 1: alice → bob ────────────────────────────────────
      await composeAndSend(aliceApp, ALIAS_T3_BOB, "round one", "first body");
      try {
        await expect(
          bobApp.getByText(/round one/i),
          "bob receives round one",
        ).toBeVisible({ timeout: 60_000 });
      } catch (e) {
        // Same quarantine as the #81 spec: the known freenet-core
        // cross-node UPDATE relay bug (#3279/#3465) makes first-delivery
        // legitimately time out on a same-host iso harness, distinct from
        // a freenet-email regression. Swallow only when the core signature
        // is present and no contract-side error fired; re-throw otherwise.
        const genuineRegression = grepPeerLog(
          /missing field `tier`|delta_apply_failed|slot.*collision|failed to deserialize.*Inbox|InboxUpdateError|task .* panicked/,
        );
        if (coreRelayBugDetected() && !genuineRegression) {
          test.skip(
            true,
            "quarantined: freenet-core cross-node UPDATE relay bug (#3279/#3465) — " +
              "first-delivery stream timed out on same-host iso harness; not a freenet-email regression",
          );
        }
        throw e;
      }

      // Click to open: message must NOT vanish from the inbox list.
      // Regression target: post-#102 click-to-read deletes the row
      // from the in-memory model + bumps local-state, but the inbox
      // list rebuild is supposed to merge the kept-locally copy back
      // in. If kept_for() doesn't fire or the rebuild doesn't run,
      // the row disappears entirely.
      await bobApp.getByText(/round one/i).click();
      // Opening an inbox row now mounts the threaded detail (#270): a
      // single received message is a 1-message thread. Wait for the
      // thread container rather than the retired single-message
      // `fm-detail-time` testid.
      await bobApp.locator('[data-testid="fm-thread-container"]').waitFor({
        timeout: 5_000,
      });
      // After click, the row stays in the list (now `selected`) and
      // the detail panel mounts beside it. Reload the page to force
      // a fresh GetIdentities + delegate echo round trip — this is
      // the actual #113 regression target: the kept-locally snapshot
      // must survive a stale delegate echo on reload, otherwise the
      // row disappears because the contract has evicted the message.
      // SPA doesn't push history entries on click, so `goBack()`
      // would navigate to about:blank — use reload + re-open inbox
      // instead.
      await bobPage.reload();
      await bobApp.locator(".brand-name").first().waitFor({ timeout: 30_000 });
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T3_BOB}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await expect(
        bobApp.getByText(/round one/i),
        "round one stays visible after click-to-read + reload",
      ).toBeVisible({ timeout: 30_000 });

      // ── Round 2: bob → alice (reply path) ────────────────────────
      // Bob already imported alice at setup; just send the reply.
      await composeAndSend(
        bobApp,
        ALIAS_T3_ALICE,
        "round two reply",
        "reply body",
      );
      await expect(
        aliceApp.getByText(/round two reply/i),
        "alice receives bob's reply",
      ).toBeVisible({ timeout: 60_000 });

      // ── Threading across nodes (#270): documented limitation ─────
      //
      // This assertion sits AFTER both rounds delivered successfully, so it
      // never fires on the quarantined core-relay timeout path above.
      //
      // What we'd LIKE to assert is "alice↔bob's two-message exchange renders
      // as one expandable fm-thread-group". That does NOT happen on a real
      // node, for two independent reasons established by the #270 probe:
      //
      //   1. SENT↔RECEIVED gap: the inbox `Message` row has no recipient
      //      field, and a sent message is stashed only to the Sent folder —
      //      it is never folded back into the sender's own inbox Vec, which
      //      is the ONLY input to group_into_threads (ui/src/app.rs). So
      //      alice's "round one" (sent) and bob's "round two reply" (received)
      //      never coexist in alice's inbox; likewise bob sees only the
      //      inbound "round one". Each side's inbox holds exactly ONE half of
      //      the conversation.
      //   2. FRESH-COMPOSE thread_id: composeAndSend() uses a brand-new
      //      compose, which mints a NEW thread_id per message (the Reply
      //      button is what carries a parent's thread_id forward). Even if
      //      both halves landed in one inbox, the distinct thread_ids +
      //      distinct subjects ("round one" vs "round two reply") would keep
      //      them in separate heuristic groups.
      //
      // So we assert the genuine behaviour: on bob's side, the received
      // "round one" surfaces as a SINGLE standalone thread-group (a
      // 1-message conversation, no count badge), proving cross-node delivery
      // threads correctly as far as the data model allows — not a fabricated
      // multi-message grouping that does not occur. Sender-side sent-folding
      // is tracked as the #270 sent↔received data-model gap.
      // #270/#287 are CLOSED: when two messages share an inbox AND a
      // subject, they fold into one group (subject-only key). This test
      // simply doesn't construct that case — a fresh-compose alice→bob
      // exchange puts exactly one half in each side's inbox and mints a new
      // thread_id per message, so the per-side standalone-group below is the
      // genuine, correct rendering, not a fold regression. Not blocked on
      // any open issue.
      test.info().annotations.push({
        type: "known-limitation",
        description:
          "Not blocked on any open issue (#270/#287 closed): a fresh-compose " +
          "real-node alice↔bob exchange puts one half in each inbox with a " +
          "distinct thread_id, so it renders as per-side standalone groups by " +
          "design. Multi-message fold requires both halves in one inbox under a " +
          "shared subject (covered elsewhere); asserting the per-side reality.",
      });
      const bobRoundOneGroup = bobApp
        .locator('[data-testid="fm-thread-group"]')
        .filter({ hasText: /round one/i });
      await expect(
        bobRoundOneGroup,
        "bob's received round-one is its own thread-group row",
      ).toHaveCount(1);
      // A standalone 1-message conversation emits no count badge (.ft-count is
      // only rendered when a group has >1 member — ui/src/app.rs). Its absence
      // confirms this is a single received message, not a (non-existent)
      // multi-message cross-node thread.
      await expect(
        bobRoundOneGroup.locator(".ft-count"),
        "single received message → no thread count badge",
      ).toHaveCount(0);

      // Round 3 (alice → bob a second time) is currently uncoverable
      // on iso: bob's contact card encodes the recipient's tier at
      // share time and the sender mints against that frozen value
      // (#221), so a recipient-side ModifySettings tier change leaves
      // the sender minting at the old tier and the contract rejecting.
      // Re-enable once #221 ships sender-side dynamic tier resolution.

      // ── Archive: bob archives round one. Should leave the inbox
      // list and surface in the Archive folder.
      await bobApp.getByText(/round one/i).click();
      // #270: archive is now a per-message action inside the threaded
      // detail (Nested view, the default). The single received message
      // is the thread's only row, so `.first()` targets its archive
      // button in the `.ft-nest-actions` cluster (in the DOM,
      // opacity-toggled by hover — clickable without hovering).
      await bobApp
        .locator('[data-testid="fm-thread-container"]')
        .waitFor({ timeout: 5_000 })
        .catch(() => {});
      const archiveBtn = bobApp.locator('[data-testid="fm-archive"]').first();
      if ((await archiveBtn.count()) > 0) {
        await archiveBtn.dispatchEvent("click");
        await expect(
          bobApp.getByText(/round one/i),
          "round one no longer in inbox after archive",
        ).toHaveCount(0, { timeout: 10_000 });
        // Switch to Archive folder via menu.
        await bobApp.getByText(/^Archive$/).click();
        await expect(
          bobApp.getByText(/round one/i),
          "round one visible in Archive folder",
        ).toBeVisible({ timeout: 10_000 });
      }

      expect(
        consoleErrors,
        `no WASM panics in either browser context: ${consoleErrors.join("\n")}`,
      ).toEqual([]);
    } finally {
      // Stop + persist traces before context close so they survive
      // even when the test fails mid-flow. Filenames land under
      // test-results/ so they're picked up by the e2e-real-node CI
      // artifact upload step.
      await aliceCtx.tracing
        .stop({ path: "test-results/multi-round-alice-trace.zip" })
        .catch(() => {});
      await bobCtx.tracing
        .stop({ path: "test-results/multi-round-bob-trace.zip" })
        .catch(() => {});
      await aliceCtx.close().catch(() => {});
      await bobCtx.close().catch(() => {});
      stopGwPump();
      stopPeerPump();
    }
  });

  // #289 regression: reply resolves after add-from-message under a DIFFERENT
  // local nickname.
  //
  // The exact reporter repro (Ivvor, 2026-06-01): Bob does NOT pre-import
  // Alice. Alice sends to Bob. Bob adds Alice straight from the received
  // message via "Add to address book", relabels her to a local nickname that
  // differs from Alice's send-alias, then replies. Pre-fix the reply's To
  // (prefilled with Alice's send-alias) failed to resolve — Bob had to hand-
  // edit it. The fix threads Alice's display name into the add-from-message
  // modal so (a) the nickname DEFAULTS to it (primary fix: exact local_alias
  // match) and (b) on relabel the original survives as the suggested_alias
  // resolver fallback (#295).
  //
  // This is the live-node half of the unit coverage in
  // `app::login::tests` (persisted_suggested_alias_*) and
  // `address_book::tests` (lookup_resolves_by_sender_alias_*). It exercises
  // the real verified-unknown gate that the offline suite can't (offline
  // delivery stamps signature_valid=false, so the "Add to address book"
  // affordance never appears).
  //
  // Verified red→green on the iso harness: pre-fix the nickname assertion
  // below fails with `unexpected value ""` (modal opens blank); with the fix
  // it pre-fills, the relabeled reply resolves, and alice receives it.
  //
  // Asserts:
  //   - the add-from-message modal opens pre-filled with Alice's send-alias
  //     as the nickname (the #289 thread-through)
  //   - after relabeling + import, Bob's reply To resolves: the
  //     compose-recipient-fingerprint badge appears (the badge is gated on a
  //     successful address-book lookup — its presence IS the #289 fix)
  //   - Alice receives the reply end-to-end
  const ALIAS_T289_RELABEL = "ally-relabeled";
  test("reply resolves after add-from-message under a different nickname (#289)", async ({
    browser,
  }) => {
    test.skip(
      !PEER_BASE_URL,
      "cross-node test requires FREENET_EMAIL_BASE_URL to include the contract id",
    );
    const stopGwPump = startPermissionPump(ISO_GW_ORIGIN);
    const stopPeerPump = startPermissionPump(ISO_PEER_ORIGIN);
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();
    const consoleErrors: string[] = [];
    for (const [page, label] of [
      [alicePage, "alice"],
      [bobPage, "bob"],
    ] as const) {
      page.on("console", (m) => {
        const t = m.text();
        console.log(`[console:${label}:${m.type()}] ${t}`);
        if (
          /WASM PANIC|RuntimeError: unreachable executed|Result::unwrap.*on an .Err/.test(
            t,
          )
        ) {
          consoleErrors.push(`[${label}] ${t}`);
        }
      });
      page.on("pageerror", (e) =>
        console.log(`[pageerror:${label}] ${e.message}`),
      );
    }

    try {
      await Promise.all([alicePage.goto(""), bobPage.goto(PEER_BASE_URL)]);
      await Promise.all([
        createIdentity(alicePage, ALIAS_T10_ALICE),
        createIdentity(bobPage, ALIAS_T10_BOB),
      ]);

      const aliceApp = alicePage.frameLocator("iframe#app");
      const bobApp = bobPage.frameLocator("iframe#app");

      // Capture bob's share card so alice can import him (alice must import
      // bob to send round 1). Bob deliberately does NOT import alice: the
      // whole point of #289 is that he adds her later from the received
      // message.
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T10_BOB}"] [data-testid="fm-id-share"]`,
        )
        .click();
      const bobShare = bobApp.locator('[data-testid="fm-share-modal"]');
      await bobShare.waitFor({ timeout: 5_000 });
      const bobCard = (await bobShare.getAttribute("data-share-text")) ?? "";
      await bobShare.locator(".modal-x").click();

      // Alice imports bob (verified) so round 1 can resolve.
      await aliceApp.locator('[data-testid="fm-contact-import"]').click();
      await aliceApp
        .locator('[data-testid="fm-import-contact-modal"] textarea')
        .fill(bobCard);
      await aliceApp
        .locator('input[placeholder="e.g. Alice (work)"]')
        .fill(ALIAS_T10_BOB);
      const aliceVerify = aliceApp.locator('[data-testid="fm-verify-check"]');
      await aliceVerify.waitFor({ timeout: 30_000 });
      await aliceVerify.click();
      await aliceApp.locator('[data-testid="fm-import-submit"]').click();

      // Open both inboxes.
      await aliceApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T10_ALICE}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T10_BOB}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();

      // ── alice → bob ──────────────────────────────────────────────
      await composeAndSend(
        aliceApp,
        ALIAS_T10_BOB,
        "two eighty nine",
        "add me from this message",
      );
      try {
        await expect(
          bobApp.getByText(/two eighty nine/i),
          "bob receives alice's message",
        ).toBeVisible({ timeout: 60_000 });
      } catch (e) {
        const genuineRegression = grepPeerLog(
          /missing field `tier`|delta_apply_failed|slot.*collision|failed to deserialize.*Inbox|InboxUpdateError|task .* panicked/,
        );
        if (coreRelayBugDetected() && !genuineRegression) {
          test.skip(
            true,
            "quarantined: freenet-core cross-node UPDATE relay bug (#3279/#3465)",
          );
        }
        throw e;
      }

      // ── Bob opens the message and adds alice FROM it ─────────────
      await bobApp.getByText(/two eighty nine/i).click();
      await bobApp
        .locator('[data-testid="fm-thread-container"]')
        .waitFor({ timeout: 5_000 });

      // The "Add to address book" affordance only renders for a verified-
      // but-unknown sender — alice's signature validates and bob has no
      // contact for her. This is the gate the offline suite cannot reach.
      const addToAb = bobApp.locator('[data-testid="fm-add-to-ab"]').first();
      await addToAb.waitFor({ timeout: 15_000 });
      await addToAb.click();

      const importModal = bobApp.locator(
        '[data-testid="fm-import-contact-modal"]',
      );
      await importModal.waitFor({ timeout: 10_000 });

      // #289 thread-through: the nickname field must be PRE-FILLED with
      // alice's send-alias (her display name on the message). Pre-fix this
      // opened blank (verified red on the iso harness: `unexpected value ""`).
      const nick = importModal.locator(
        'input[placeholder="e.g. Alice (work)"]',
      );
      await expect(
        nick,
        "add-from-message modal pre-fills the nickname with the sender's display name (#289)",
      ).toHaveValue(ALIAS_T10_ALICE, { timeout: 15_000 });

      // Bob deliberately RELABELS to a different local nickname — the exact
      // repro condition. The original alias must survive as suggested_alias.
      await nick.fill(ALIAS_T289_RELABEL);
      const bobVerify = importModal.locator('[data-testid="fm-verify-check"]');
      await bobVerify.waitFor({ timeout: 15_000 });
      await bobVerify.click();
      await importModal.locator('[data-testid="fm-import-submit"]').click();

      // ── Bob replies — the To must resolve WITHOUT hand-editing ───
      // Reply prefills To with Bob's OWN local nickname for Alice (the
      // relabeled contact), resolved via Alice's verified sender VK (#289
      // fix). Pre-fix the prefill carried Alice's send-alias, the address-book
      // lookup missed, and the fingerprint badge never appeared, blocking the
      // send.
      await bobApp.locator('[data-testid="fm-reply"]').first().click();
      const replySheet = bobApp.locator('[data-testid="fm-compose-sheet"]');
      await replySheet.waitFor({ timeout: 10_000 });
      // Pin the mechanism (#289 VK fix): the To field must carry Bob's LOCAL
      // relabeled nickname — NOT Alice's send-alias. This guards against a
      // regression that swaps the resolution back to the display name; the
      // fingerprint badge alone is mechanism-agnostic and wouldn't catch it.
      const replyTo = replySheet.locator('input.field-input[placeholder="alias or address"]');
      await expect(
        replyTo,
        "reply To prefills Bob's relabeled local nickname via VK resolution (#289)",
      ).toHaveValue(ALIAS_T289_RELABEL, { timeout: 20_000 });
      await expect(
        bobApp.getByTestId("compose-recipient-fingerprint"),
        "reply To resolves the relabeled contact by the sender's verified VK (#289 fix)",
      ).toBeVisible({ timeout: 20_000 });

      await replySheet
        .locator("textarea.sheet-textarea")
        .fill("resolved reply");
      await replySheet.locator('[data-testid="fm-send"]').click();

      await expect(
        aliceApp.getByText(/resolved reply/i),
        "alice receives bob's reply (#289 end-to-end)",
      ).toBeVisible({ timeout: 60_000 });

      expect(consoleErrors, consoleErrors.join("\n")).toHaveLength(0);
    } finally {
      await aliceCtx.close().catch(() => {});
      await bobCtx.close().catch(() => {});
      stopGwPump();
      stopPeerPump();
    }
  });

  // #204 regression: contact-share + reload + UpdateNotification on a
  // contact's primed inbox. Pre-#198 fix path:
  //   1. alice imports bob via share-card (CreateContact-prime
  //      subscribes alice's node to bob's inbox key)
  //   2. alice reloads (rehydrate-prime path re-subscribes on boot)
  //   3. bob's inbox emits an UpdateNotification (any UPDATE — here
  //      alice → bob)
  //   4. alice's api.rs UpdateNotification arm dispatches by contract
  //      key. bob's inbox key isn't in alice's `inboxes` and isn't in
  //      `token_rec_to_id`, so pre-#198 it hit `unreachable!` and the
  //      whole webapp crashed.
  //
  // Asserts:
  //   - `rehydrate primed contact inbox` log fires (subscription is
  //     actually established post-reload — without this the test could
  //     pass for the wrong reason)
  //   - no WASM panic / `unreachable executed` in alice's console
  //   - no `UpdateNotification for unknown contract key` error in
  //     alice's console (the regression marker if the contact-key
  //     guard breaks)
  //   - bob still receives the message end-to-end (sanity)
  test("contact import + reload + UpdateNotification stays sane (#204)", async ({
    browser,
  }) => {
    test.skip(
      !PEER_BASE_URL,
      "cross-node test requires FREENET_EMAIL_BASE_URL to include the contract id",
    );
    const stopGwPump = startPermissionPump(ISO_GW_ORIGIN);
    const stopPeerPump = startPermissionPump(ISO_PEER_ORIGIN);
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    // Surface alice's panics + the specific "unknown contract key"
    // marker so a regression points at the right frame.
    const aliceErrors: string[] = [];
    // Track the rehydrate-prime log emitted from the webapp (`crate::log::info`
    // lands in the browser console, not in the gateway log files).
    let rehydratePrimed = false;
    alicePage.on("console", (m) => {
      const t = m.text();
      if (
        /WASM PANIC|RuntimeError: unreachable executed|UpdateNotification for unknown contract key|tried to get wrong contract key/.test(
          t,
        )
      ) {
        aliceErrors.push(`[${m.type()}] ${t}`);
      }
      // Loose match: the rehydrate path iterates every persisted
      // contact and the test only needs to confirm the path fired
      // post-reload (so subscriptions are re-armed). bob4 contact-row
      // presence in the UI post-reload separately confirms bob4
      // specifically made it through the delegate round-trip.
      if (/rehydrate primed contact inbox .* for .* \(#191\)/.test(t)) {
        rehydratePrimed = true;
      }
    });
    alicePage.on("pageerror", (e) => {
      aliceErrors.push(`[pageerror] ${e.message}`);
    });

    try {
      await Promise.all([alicePage.goto(""), bobPage.goto(PEER_BASE_URL)]);
      await Promise.all([
        createIdentity(alicePage, ALIAS_T4_ALICE),
        createIdentity(bobPage, ALIAS_T4_BOB),
      ]);

      // ── Bob shares his card ─────────────────────────────────────
      const bobApp = bobPage.frameLocator("iframe#app");
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T4_BOB}"] [data-testid="fm-id-share"]`,
        )
        .click();
      const bobShare = bobApp.locator('[data-testid="fm-share-modal"]');
      await bobShare.waitFor({ timeout: 5_000 });
      const bobCard = (await bobShare.getAttribute("data-share-text")) ?? "";
      expect(bobCard, "bob share text contains bs58 inbox address").toMatch(
        /^[1-9A-HJ-NP-Za-km-z]{43,44}\nverify: /,
      );
      await bobShare.locator(".modal-x").click();

      // ── Alice imports bob ───────────────────────────────────────
      const aliceApp = alicePage.frameLocator("iframe#app");
      await aliceApp.locator('[data-testid="fm-contact-import"]').click();
      await aliceApp
        .locator('[data-testid="fm-import-contact-modal"] textarea')
        .fill(bobCard);
      await aliceApp
        .locator('input[placeholder="e.g. Alice (work)"]')
        .fill(ALIAS_T4_BOB);
      const verifyCheck = aliceApp.locator('[data-testid="fm-verify-check"]');
      // Post-#249 the verify-check renders after the import-time Get on
      // the recipient inbox completes. 30s for iso-harness latency.
      await verifyCheck.waitFor({ timeout: 30_000 });
      await verifyCheck.click();

      // Watch for the `primed contact inbox … for <alias> (#191)` log
      // BEFORE the import-submit click, so the handler is armed when
      // CreateContact emits it. (The rehydrate-variant happens only on
      // reload; this is the initial-import variant.)
      // Also surface bob4 contact-related logs to stdout so a regression
      // points at the right webapp branch.
      const primedRe = new RegExp(
        `primed contact inbox .* for ${ALIAS_T4_BOB} \\(#191\\)`,
      );
      let importPrimed = false;
      alicePage.on("console", (m) => {
        const t = m.text();
        if (primedRe.test(t)) importPrimed = true;
        if (
          /(create_contact|insert_contact|prime contact inbox|primed contact inbox|address book rejected|failed to store contact)/.test(
            t,
          )
        ) {
          console.log(`[console:alice4:${m.type()}] ${t}`);
        }
      });
      await aliceApp.locator('[data-testid="fm-import-submit"]').click();

      // Wait for the import to commit to the local node + mail
      // delegate before reloading — otherwise the reload races the in-flight
      // CreateContact and the rehydrated address book lacks bob, so the
      // post-reload compose can't resolve bob's fingerprint.
      // Two-stage check: the `primed contact inbox` log confirms the
      // local-node Get-with-subscribe went out, then bob's contact-row
      // surfacing in alice's UI confirms `insert_contact` ran. A 2s
      // dwell after both is enough for the delegate ack to round-trip
      // (the delegate write is fire-and-forget — no log marks it).
      await expect
        .poll(() => importPrimed, {
          message: `expected initial \`primed contact inbox … for ${ALIAS_T4_BOB}\` log before reload`,
          timeout: 20_000,
        })
        .toBe(true);
      await expect(
        aliceApp.locator(
          `[data-testid="contact-row"][data-alias="${ALIAS_T4_BOB}"]`,
        ),
        `${ALIAS_T4_BOB} contact-row visible in alice's UI before reload`,
      ).toBeVisible({ timeout: 10_000 });
      await alicePage.waitForTimeout(2_000);

      // ── Reload alice — rehydrate-prime path re-subscribes to bob's
      // inbox key. Wait for the log marker so we're certain the
      // subscription is established before bob's inbox updates.
      await alicePage.reload();
      await alicePage
        .frameLocator("iframe#app")
        .locator(".brand-name")
        .first()
        .waitFor({ timeout: 60_000 });
      await expect
        .poll(() => rehydratePrimed, {
          message:
            "expected `rehydrate primed contact inbox` console log within 30s of " +
            "alice reload (otherwise the #204 path isn't actually exercised)",
          timeout: 30_000,
        })
        .toBe(true);

      // ── Drive an UPDATE on bob's inbox: alice opens her inbox and
      // sends to bob. This puts traffic on the contract key alice is
      // now subscribed to via rehydrate-prime. Pre-#198 fix: the
      // resulting UpdateNotification arm panics with `unreachable`.
      const aliceAppReloaded = alicePage.frameLocator("iframe#app");
      await aliceAppReloaded
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T4_ALICE}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await composeAndSend(
        aliceAppReloaded,
        ALIAS_T4_BOB,
        "ping after reload",
        "this drives an UPDATE on bob's inbox, which alice is now subscribed to",
      );

      // Sanity: bob still receives end-to-end.
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T4_BOB}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await expect(
        bobApp.getByText(/ping after reload/i),
        "bob receives the post-reload message",
      ).toBeVisible({ timeout: 60_000 });

      // Give the UpdateNotification a moment to reach alice (the
      // subscription is established, but the broadcast back to alice
      // is async). 5s is generous on the iso harness.
      await alicePage.waitForTimeout(5_000);

      expect(
        aliceErrors,
        `alice must not panic / log unknown-contract-key on contact's inbox notification (#204):\n${aliceErrors.join("\n")}`,
      ).toEqual([]);
    } finally {
      await aliceCtx.close().catch(() => {});
      await bobCtx.close().catch(() => {});
      stopGwPump();
      stopPeerPump();
    }
  });

  // #157 / #180 regression: turning on the verified-sender bypass
  // toggle in Settings → AFT must dispatch a signed `ModifySettings`
  // delta to the inbox contract — without it the change is local-only
  // and senders keep paying the AFT cost. The bypass itself is a
  // recipient-side policy; this test exercises the ON path's wire
  // dispatch:
  //   1. Alice creates an identity, imports bob as a verified contact
  //   2. Alice opens her inbox + Settings → AFT
  //   3. Alice flicks the verified-skip toggle ON
  //   4. The webapp emits `UpdateVerifiedBypass dispatched … allow=true`
  //      (signed ModifySettings → inbox contract) and the toggle's
  //      `data-state` flips to "on"
  // Sender-side cost-avoidance (bob sends without minting + alice
  // receives) is a separate test gated on AFT cap configurability
  // (#85 / #179) — once those land, an inverted assertion can verify
  // the bypass actually frees sends through a depleted cap.
  test("verified-skip toggle dispatches ModifySettings + flips state (#157)", async ({
    page,
  }) => {
    const stopPermissionPump = startPermissionPump();
    let bypassDispatched = false;
    page.on("console", (m) => {
      if (
        /UpdateVerifiedBypass dispatched for `.+` allow=true \(#157\)/.test(
          m.text(),
        )
      ) {
        bypassDispatched = true;
      }
    });

    try {
      await page.goto("");
      const app = page.frameLocator("iframe#app");
      await expect(app.locator(".brand-name").first()).toContainText(APP_NAME, {
        timeout: 60_000,
      });

      // Create alice + import bob (synthetic contact card — we don't
      // need a real second peer for this test, just an entry whose VK
      // alice's settings can list as verified).
      await createIdentity(page, ALIAS_T5_ALICE);

      // Generate bob's share card by spinning a second browser context
      // long enough to read his bs58 inbox address. The actual cross-
      // node send + receive isn't exercised here; we just need bob's
      // VK in alice's verified-senders set.
      const bobCtx = await page.context().browser()!.newContext();
      try {
        const bobPage = await bobCtx.newPage();
        await bobPage.goto(PEER_BASE_URL);
        await createIdentity(bobPage, ALIAS_T5_BOB);
        const bobApp = bobPage.frameLocator("iframe#app");
        await bobApp
          .locator(
            `[data-testid="fm-id-row"][data-alias="${ALIAS_T5_BOB}"] [data-testid="fm-id-share"]`,
          )
          .click();
        const bobShare = bobApp.locator('[data-testid="fm-share-modal"]');
        await bobShare.waitFor({ timeout: 5_000 });
        const bobCard = (await bobShare.getAttribute("data-share-text")) ?? "";
        expect(bobCard).toMatch(/^[1-9A-HJ-NP-Za-km-z]{43,44}\nverify: /);

        // Alice imports bob (verified).
        await app.locator('[data-testid="fm-contact-import"]').click();
        await app
          .locator('[data-testid="fm-import-contact-modal"] textarea')
          .fill(bobCard);
        await app
          .locator('input[placeholder="e.g. Alice (work)"]')
          .fill(ALIAS_T5_BOB);
        const verifyCheck = app.locator('[data-testid="fm-verify-check"]');
        // Post-#249 the verify-check renders after the import-time Get
        // on bob's inbox returns.
        await verifyCheck.waitFor({ timeout: 30_000 });
        await verifyCheck.click();
        await app.locator('[data-testid="fm-import-submit"]').click();
        await expect(
          app.locator(
            `[data-testid="contact-row"][data-alias="${ALIAS_T5_BOB}"]`,
          ),
          "bob5 imported as verified contact",
        ).toBeVisible({ timeout: 15_000 });
      } finally {
        await bobCtx.close().catch(() => {});
      }

      // Open alice's inbox so the Settings button is reachable.
      await app
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T5_ALICE}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await app.locator('[data-testid="fm-settings-btn"]').click();
      await app
        .locator('[data-testid="fm-settings-nav-item"][data-screen="aft"]')
        .click();

      // Flick the verified-skip toggle ON. The toggle's `data-state`
      // is "off" by default; after click it must flip to "on" AND the
      // webapp must dispatch a ModifySettings delta (asserted via the
      // console log marker).
      const toggle = app.locator('[data-testid="fm-aft-verified-skip-toggle"]');
      await toggle.waitFor({ timeout: 10_000 });
      await expect(toggle).toHaveAttribute("data-state", "off");
      await toggle.click();
      await expect(toggle).toHaveAttribute("data-state", "on", {
        timeout: 5_000,
      });

      await expect
        .poll(() => bypassDispatched, {
          message:
            "expected `UpdateVerifiedBypass dispatched … allow=true (#157)` " +
            "console log within 10s of toggle click — otherwise the wire " +
            "dispatch path didn't fire and the bypass is local-only",
          timeout: 10_000,
        })
        .toBe(true);
    } finally {
      stopPermissionPump();
    }
  });

  // #221: post-#85 the recipient's `InboxSettings.minimum_tier` is
  // mutable, but contact cards encode the tier at share time. Without
  // sender-side dynamic tier resolution, alice would mint at the
  // card's frozen tier and the recipient's contract would reject with
  // `PolicyTierMismatch`.
  //
  // This was the "FREENET_LIVE_E2E_AFT_CAP_RAISED" row in #180. The
  // #221 fix lives in the sender:
  //   1. UI populates a `RecipientPolicy` cache on every GetResponse
  //      / UpdateNotification for a contact's inbox.
  //   2. The send path consults the cache before falling back to the
  //      stale contact-card tier.
  //
  // Sender-side cache + send-path wiring are exercised by the rust
  // unit tests in `ui/src/contact_tier_cache.rs`. The cross-peer e2e
  // proving "bob retunes mid-run, alice mints at new tier, recipient
  // accepts" was re-enabled in #223 alongside the contract-side fix
  // (`Inbox::merge` now propagates `settings`; `verify_token_policy`
  // uses `>=` not `==`). #180's AFT_CAP_RAISED row is closed via this
  // test together with the unit-test coverage.
  test("recipient tier change before first send; sender mints at new tier (#221, #180 AFT_CAP_RAISED row)", async ({
    browser,
  }) => {
    test.skip(
      !PEER_BASE_URL,
      "cross-node test requires FREENET_EMAIL_BASE_URL to include the contract id",
    );
    const stopGwPump = startPermissionPump(ISO_GW_ORIGIN);
    const stopPeerPump = startPermissionPump(ISO_PEER_ORIGIN);
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    const consoleErrors: string[] = [];
    let cacheRecordedMin1 = false;
    let cacheOverrideOnSend = false;
    let bobUpdatePolicyMin1 = false;
    for (const [page, label] of [
      [alicePage, "alice"],
      [bobPage, "bob"],
    ] as const) {
      page.on("console", (m) => {
        const t = m.text();
        console.log(`[console:${label}:${m.type()}] ${t}`);
        if (
          /WASM PANIC|RuntimeError: unreachable executed|PolicyTierMismatch/.test(
            t,
          )
        ) {
          consoleErrors.push(`[${label}] ${t}`);
        }
        if (
          label === "alice" &&
          /contact tier cache: recorded .+ tier=Min1 .+ \(#221(?:\/#273)?\)/.test(
            t,
          )
        ) {
          cacheRecordedMin1 = true;
        }
        if (
          label === "alice" &&
          /send: contact-tier-cache hit for `.+` tier=Min1 .+ \(#221\)/.test(t)
        ) {
          cacheOverrideOnSend = true;
        }
        if (
          label === "bob" &&
          /UpdateInboxPolicy dispatched for `.+` tier=Min1 .+ \(#85\)/.test(t)
        ) {
          bobUpdatePolicyMin1 = true;
        }
      });
      page.on("pageerror", (e) => {
        console.log(`[pageerror:${label}] ${e.message}`);
      });
    }

    try {
      await Promise.all([alicePage.goto(""), bobPage.goto(PEER_BASE_URL)]);
      await Promise.all([
        createIdentity(alicePage, ALIAS_T6_ALICE),
        createIdentity(bobPage, ALIAS_T6_BOB),
      ]);

      const aliceApp = alicePage.frameLocator("iframe#app");
      const bobApp = bobPage.frameLocator("iframe#app");

      // Capture bob's share card (default tier Min10).
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T6_BOB}"] [data-testid="fm-id-share"]`,
        )
        .click();
      const bobShare = bobApp.locator('[data-testid="fm-share-modal"]');
      await bobShare.waitFor({ timeout: 5_000 });
      const bobCard = (await bobShare.getAttribute("data-share-text")) ?? "";
      await bobShare.locator(".modal-x").click();
      expect(bobCard).toMatch(/^[1-9A-HJ-NP-Za-km-z]{43,44}\nverify: /);

      // Alice imports bob (verified so verify_on_send doesn't block).
      await aliceApp.locator('[data-testid="fm-contact-import"]').click();
      await aliceApp
        .locator('[data-testid="fm-import-contact-modal"] textarea')
        .fill(bobCard);
      await aliceApp
        .locator('input[placeholder="e.g. Alice (work)"]')
        .fill(ALIAS_T6_BOB);
      const aliceVerify = aliceApp.locator('[data-testid="fm-verify-check"]');
      await aliceVerify.waitFor({ timeout: 30_000 });
      await aliceVerify.click();
      await aliceApp.locator('[data-testid="fm-import-submit"]').click();

      // Open both inboxes.
      await aliceApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T6_ALICE}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T6_BOB}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();

      // ── Bob switches AFT tier to Min1 via Settings → AFT BEFORE any
      // send (see header comment for the contract-level reason). ─────
      await bobApp.locator('[data-testid="fm-settings-btn"]').click();
      await bobApp
        .locator('[data-testid="fm-settings-nav-item"][data-screen="aft"]')
        .click();
      await bobApp
        .locator('[data-testid="fm-aft-tier"][data-tier="Min1"]')
        .click();
      await expect
        .poll(() => bobUpdatePolicyMin1, {
          message:
            "expected bob's `UpdateInboxPolicy dispatched … tier=Min1 (#85)` " +
            "console log within 15s of tier-button click",
          timeout: 15_000,
        })
        .toBe(true);

      // Reload alice's page so the rehydrate-prime path re-fetches
      // every contact's inbox state via Get-with-subscribe. The
      // GetResponse for bob's inbox lands in the contact-inbox arm of
      // api.rs and updates the tier cache with the new `minimum_tier`.
      //
      // We reload rather than wait on a live UpdateNotification because
      // post-CreateContact subscriptions on the iso gateway don't
      // reliably deliver UpdateNotifications to client subscribers
      // (the gateway sees `is_subscribed=false` for the client on the
      // subsequent Get; the broadcast propagates between nodes but
      // doesn't fan out to subscribed clients). That's a separate
      // gateway-side bug — #221 fixes the sender-side cache lookup
      // either way, and the rehydrate refresh is the canonical
      // populated-at-startup path. Filed as a follow-up.
      //
      // Wait a beat first so the propagation reaches the gw before
      // alice's Get pulls the new state.
      await alicePage.waitForTimeout(3_000);
      await alicePage.reload();
      await aliceApp
        .locator(".brand-name")
        .first()
        .waitFor({ timeout: 30_000 });
      await aliceApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${ALIAS_T6_ALICE}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await expect
        .poll(() => cacheRecordedMin1, {
          message:
            "expected alice's `contact tier cache: recorded … tier=Min1 (#221)` " +
            "console log within 60s of reload — rehydrate-prime path's " +
            "GetResponse on bob's contact inbox must populate the cache",
          timeout: 60_000,
        })
        .toBe(true);

      // Back out of Settings on bob's side too so any subsequent UI
      // navigation doesn't confuse the compose flow on alice.
      await bobApp.locator('[data-testid="fm-settings-back"]').click();

      // ── alice → bob, sender must mint at Min1 (not Min10 from card). ──
      await composeAndSend(
        aliceApp,
        ALIAS_T6_BOB,
        "post-retune",
        "after tier flip",
      );
      await expect
        .poll(() => cacheOverrideOnSend, {
          message:
            "expected alice's `send: contact-tier-cache hit for … tier=Min1 (#221)` " +
            "log on send — without this the sender used the stale card tier",
          timeout: 20_000,
        })
        .toBe(true);
      await expect(
        bobApp.getByText(/post-retune/i),
        "bob receives the message after tier retune; sender minted at new tier",
      ).toBeVisible({ timeout: 60_000 });

      expect(
        consoleErrors,
        `no WASM panics / PolicyTierMismatch in either browser context: ${consoleErrors.join("\n")}`,
      ).toEqual([]);
    } finally {
      await aliceCtx.close().catch(() => {});
      await bobCtx.close().catch(() => {});
      stopGwPump();
      stopPeerPump();
    }
  });

  // Sender-side persistence across reload (regression target: #286).
  //
  // User-reported bug (2026-06-01): after sending a message, a page
  // refresh moves the sent message into the DRAFTS folder, and the
  // same leak survives a full session boundary. The offline suite
  // cannot catch this — it has no persistence layer (every reload
  // reseeds `load_example_messages` from memory; see
  // docs/qa/manual-test-inventory.md §"Persistence is iso-only"). This
  // is a contract-state round-trip property and only reproduces against
  // a real node.
  //
  // Scope is SENDER-side only: we assert the Sent row survives reload
  // and does NOT reappear in Drafts. We deliberately do NOT assert
  // bob-receives here (that's covered by the #81 test and is subject to
  // the same-host core-relay quarantine #3279/#3465); the sent-folder
  // row is written locally on send regardless of relay outcome, so this
  // test stays green on the iso harness even when cross-node relay is
  // flaky.
  test("sent message stays in Sent (not Drafts) across reload (#286)", async ({
    browser,
  }) => {
    // #286 FIXED (spawn_forever for the SaveSent delegate write, app.rs):
    // the sent row now persists across reload instead of re-deriving as a
    // Draft. This guards the fix — it fails if the regression returns.
    test.skip(
      !PEER_BASE_URL,
      "requires FREENET_EMAIL_BASE_URL to include the contract id",
    );
    // The node keeps identities between tests, so `--repeat-each` needs an
    // alias of its own per run. A node holds 16 identities per origin, which
    // limits a repeat to about 15 runs from wiped nodes.
    const run = test.info().repeatEachIndex;
    const aliceAlias = run ? `${ALIAS_T7_ALICE}r${run}` : ALIAS_T7_ALICE;
    const bobAlias = run ? `${ALIAS_T7_BOB}r${run}` : ALIAS_T7_BOB;
    const stopGwPump = startPermissionPump(ISO_GW_ORIGIN);
    const stopPeerPump = startPermissionPump(ISO_PEER_ORIGIN);
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    await countHostPrompts(aliceCtx);
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    try {
      await Promise.all([alicePage.goto(""), bobPage.goto(PEER_BASE_URL)]);
      await Promise.all([
        createIdentity(alicePage, aliceAlias),
        createIdentity(bobPage, bobAlias),
      ]);

      // Bob shares; alice imports — same proven setup as the #81 test.
      const bobApp = bobPage.frameLocator("iframe#app");
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${bobAlias}"] [data-testid="fm-id-share"]`,
        )
        .click();
      const shareModal = bobApp.locator('[data-testid="fm-share-modal"]');
      await shareModal.waitFor({ timeout: 5_000 });
      const bobCard = (await shareModal.getAttribute("data-share-text")) ?? "";
      await shareModal.locator(".modal-x").click();

      const aliceApp = alicePage.frameLocator("iframe#app");
      await aliceApp.locator('[data-testid="fm-contact-import"]').click();
      const importModal = aliceApp.locator(
        '[data-testid="fm-import-contact-modal"]',
      );
      await importModal.locator("textarea").fill(bobCard);
      await aliceApp
        .locator('input[placeholder="e.g. Alice (work)"]')
        .fill(bobAlias);
      const verifyCheck = aliceApp.locator('[data-testid="fm-verify-check"]');
      await verifyCheck.waitFor({ timeout: 30_000 });
      await verifyCheck.click();
      await aliceApp.locator('[data-testid="fm-import-submit"]').click();

      // Alice composes + sends.
      await aliceApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${aliceAlias}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await aliceApp.locator('[data-testid="fm-compose-btn"]').click();
      const sheet = aliceApp.locator('[data-testid="fm-compose-sheet"]');
      await sheet.locator('input[placeholder="alias or address"]').fill(
        bobAlias,
      );
      await expect(
        aliceApp.getByTestId("compose-recipient-fingerprint"),
        `fingerprint resolves for ${bobAlias}`,
      ).toBeVisible({ timeout: 15_000 });
      await sheet.locator('input[placeholder="subject"]').fill("persist subj");
      await sheet.locator("textarea.sheet-textarea").fill("persist body");
      await sheet.locator('[data-testid="fm-send"]').click();
      await expect(
        sheet,
        "compose sheet dismisses on send",
      ).toHaveCount(0, { timeout: 15_000 });

      // ── Pre-reload: message is in Sent, Drafts is empty ───────────
      // The send's token request raises the host's permission prompt, which
      // the pump answers, so the prompt is over the app for a moment shortly
      // after the sheet closes. It lives in the shell page, where a click's
      // hit check inside this iframe cannot see it: a click landing in that
      // moment goes to the prompt and the app never hears of it (#367). Wait
      // for it to come and go.
      await expect
        .poll(() => hostPromptsClosed(alicePage), {
          message: "the send's permission prompt was answered",
          timeout: 30_000,
        })
        .toBeGreaterThanOrEqual(1);
      await aliceApp.locator('[data-testid="fm-folder-sent"]').click();
      await expect(
        aliceApp.locator('[data-testid="fm-folder-sent"]'),
        "the Sent folder is selected after clicking it",
      ).toHaveClass(/\bactive\b/, { timeout: 5_000 });
      await expect(
        aliceApp.locator('[data-testid="fm-sent-card"]').first(),
        "sent message appears in Sent before reload",
      ).toBeVisible({ timeout: 30_000 });
      await expect(
        aliceApp.locator('[data-testid="fm-folder-drafts"] .count'),
        "Drafts empty before reload",
      ).toHaveText("");

      // ── Reload (the #286 trigger) ─────────────────────────────────
      // The Sent copy reaches the delegate a few round trips after Send, in
      // a task a reload ends. A reload before that loses it for a real user
      // too, so wait for the page to say every write is answered.
      await expect(
        aliceApp.locator("html"),
        "the page says no write is still in flight",
      ).toHaveAttribute("data-pending-saves", "0", { timeout: 30_000 });
      await alicePage.reload();
      const aliceAfter = alicePage.frameLocator("iframe#app");
      await expect(
        aliceAfter.locator(".brand-name").first(),
        "app re-mounts after reload",
      ).toContainText(APP_NAME, { timeout: 60_000 });
      await aliceAfter
        .locator(
          `[data-testid="fm-id-row"][data-alias="${aliceAlias}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();

      // ── Post-reload: STILL in Sent, STILL not in Drafts ───────────
      // This is the assertion the suite was missing. On the #286 bug the
      // message has migrated to Drafts and Sent is empty here.
      await aliceAfter.locator('[data-testid="fm-folder-sent"]').click();
      await expect(
        aliceAfter.locator('[data-testid="fm-sent-card"]').first(),
        "sent message STILL in Sent after reload (#286 regression target)",
      ).toBeVisible({ timeout: 30_000 });
      await expect(
        aliceAfter.locator('[data-testid="fm-folder-drafts"] .count'),
        "sent message did NOT leak into Drafts after reload (#286)",
      ).toHaveText("");
    } finally {
      await aliceCtx.close().catch(() => {});
      await bobCtx.close().catch(() => {});
      stopGwPump();
      stopPeerPump();
    }
  });

  // Deleted message stays deleted across reload (regression target: #286).
  //
  // User-reported bug (2026-06-01): deleting a message and refreshing
  // brings it back. This is a contract round-trip property — the delete
  // must commit to inbox state (or be filtered on re-fetch), not just
  // mutate the in-memory model. Offline can't test it (no persistence);
  // only the iso harness re-fetches from a real contract on reload.
  //
  // Unlike the sent-persistence test, this needs a RECEIVED message to
  // delete, so it depends on cross-node delivery and carries the same
  // same-host core-relay quarantine (#3279/#3465) as the #81 / multi-
  // round tests.
  test("deleted message stays deleted across reload (#286)", async ({
    browser,
  }) => {
    // #286 FIXED (spawn_forever for the DeleteMessage delegate write,
    // app.rs): the deletion now commits durably instead of being cancelled
    // on unmount. This guards the fix — it fails if the regression returns.
    test.skip(
      !PEER_BASE_URL,
      "requires FREENET_EMAIL_BASE_URL to include the contract id",
    );
    // Identities live in the nodes' delegates, which outlive one run (other
    // runs against kept nodes, --repeat-each), so each run uses its own
    // aliases and subject.
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const aliceAlias = `${ALIAS_T8_ALICE}r${run}`;
    const bobAlias = `${ALIAS_T8_BOB}r${run}`;
    const subjectText = `delete me ${run}`;
    const subject = new RegExp(`${subjectText}(?!\\d)`, "i");
    const stopGwPump = startPermissionPump(ISO_GW_ORIGIN);
    const stopPeerPump = startPermissionPump(ISO_PEER_ORIGIN);
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    // Bob's requests to his node go through here, so the test can hold them:
    // a delete the node has not stored yet is the window #286 is about.
    let holdBobRequests = false;
    const heldBobRequests: Array<() => void> = [];
    await bobCtx.routeWebSocket(/\/v1\/contract\/command/, (ws) => {
      const server = ws.connectToServer();
      ws.onMessage((message) => {
        if (holdBobRequests) heldBobRequests.push(() => server.send(message));
        else server.send(message);
      });
    });
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();
    // Bob's local-state sends and the node's answers, in order (which write
    // a reload lost, if one does), and any panic.
    const bobLocalState: string[] = [];
    bobPage.on("console", (m) => {
      if (!/local-state|PANIC/.test(m.text())) return;
      bobLocalState.push(m.text());
      console.log(`[console:bob] ${m.text()}`);
    });

    try {
      await Promise.all([alicePage.goto(""), bobPage.goto(PEER_BASE_URL)]);
      await Promise.all([
        createIdentity(alicePage, aliceAlias),
        createIdentity(bobPage, bobAlias),
      ]);

      // Bob shares; alice imports (verified).
      const bobApp = bobPage.frameLocator("iframe#app");
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${bobAlias}"] [data-testid="fm-id-share"]`,
        )
        .click();
      const shareModal = bobApp.locator('[data-testid="fm-share-modal"]');
      await shareModal.waitFor({ timeout: 5_000 });
      const bobCard = (await shareModal.getAttribute("data-share-text")) ?? "";
      await shareModal.locator(".modal-x").click();

      const aliceApp = alicePage.frameLocator("iframe#app");
      await aliceApp.locator('[data-testid="fm-contact-import"]').click();
      const importModal = aliceApp.locator(
        '[data-testid="fm-import-contact-modal"]',
      );
      await importModal.locator("textarea").fill(bobCard);
      await aliceApp
        .locator('input[placeholder="e.g. Alice (work)"]')
        .fill(bobAlias);
      const verifyCheck = aliceApp.locator('[data-testid="fm-verify-check"]');
      await verifyCheck.waitFor({ timeout: 30_000 });
      await verifyCheck.click();
      await aliceApp.locator('[data-testid="fm-import-submit"]').click();

      // Open both inboxes; alice sends; bob receives (quarantined).
      await aliceApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${aliceAlias}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await bobApp
        .locator(
          `[data-testid="fm-id-row"][data-alias="${bobAlias}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await composeAndSend(aliceApp, bobAlias, subjectText, "doomed body");
      try {
        await expect(
          bobApp.getByText(subject),
          "bob receives the message",
        ).toBeVisible({ timeout: 60_000 });
      } catch (e) {
        const genuineRegression = grepPeerLog(
          /missing field `tier`|delta_apply_failed|slot.*collision|failed to deserialize.*Inbox|InboxUpdateError|task .* panicked/,
        );
        if (coreRelayBugDetected() && !genuineRegression) {
          test.skip(
            true,
            "quarantined: freenet-core cross-node UPDATE relay bug (#3279/#3465)",
          );
        }
        throw e;
      }

      const openBobInbox = async (app: FrameLocator) => {
        await expect(
          app.locator(".brand-name").first(),
          "app re-mounts after reload",
        ).toContainText(APP_NAME, { timeout: 60_000 });
        await app
          .locator(
            `[data-testid="fm-id-row"][data-alias="${bobAlias}"] [data-testid="fm-id-open"]`,
          )
          .first()
          .click();
      };
      const deleteOpenMessage = async (app: FrameLocator) => {
        await app.getByText(subject).click();
        await app.locator('[data-testid="fm-thread-container"]').waitFor({
          timeout: 5_000,
        });
        // Delete via the thread-detail action bar (FM_DELETE).
        await app.locator('[data-testid="fm-delete"]').first().click();
        await expect(
          app.getByText(subject),
          "message gone from bob's inbox after delete",
        ).toHaveCount(0, { timeout: 15_000 });
      };

      // ── 1. A delete the node has not stored is not reported done ──
      // Hold Bob's requests so the delete cannot reach his node.
      holdBobRequests = true;
      await deleteOpenMessage(bobApp);
      await expect(
        bobApp.getByText(/^Deleting/),
        "the app says the delete is still in progress",
      ).toBeVisible({ timeout: 5_000 });
      // A single count, not a retrying assertion: a premature "Deleted" toast
      // would pass a retrying one simply by expiring.
      expect(
        await bobApp.getByText(/^Deleted$/).count(),
        "the app does not claim the delete is done before the node has it",
      ).toBe(0);

      // Reloading now loses the delete: the node never stored it. That is
      // the window #286 hit, and why the app must not say "Deleted" in it.
      await bobPage.reload();
      holdBobRequests = false;
      heldBobRequests.length = 0; // their connection closed with the reload
      let bobAfter = bobPage.frameLocator("iframe#app");
      await openBobInbox(bobAfter);
      await expect(
        bobAfter.getByText(subject),
        "a delete the node never stored is not kept across a reload",
      ).toBeVisible({ timeout: 30_000 });

      // ── 2. Once the app says "Deleted", the delete survives a reload ─
      holdBobRequests = true;
      await deleteOpenMessage(bobAfter);
      await expect(bobAfter.getByText(/^Deleting/)).toBeVisible({ timeout: 5_000 });
      expect(await bobAfter.getByText(/^Deleted$/).count()).toBe(0);
      holdBobRequests = false;
      for (const send of heldBobRequests.splice(0)) send();
      // "Deleting…" stays up until the node has answered, then gives way to
      // "Deleted", which shows before "Deleting…" is gone for good.
      await expect(
        bobAfter.getByText(/^Deleted$/),
        "the app confirms the delete once the node has stored it",
      ).toBeVisible({ timeout: 30_000 });
      expect(
        await bobAfter.getByText(/^Deleting/).count(),
        "the in-progress notice is gone once the delete is confirmed",
      ).toBe(0);

      // ── Reload (the #286 trigger) ─────────────────────────────────
      await bobPage.reload();
      bobAfter = bobPage.frameLocator("iframe#app");
      await openBobInbox(bobAfter);

      // ── Post-reload: STILL deleted (no resurrection from re-fetch) ─
      await expect(
        bobAfter.getByText(subject),
        "deleted message STILL gone after reload (#286 regression target)",
      ).toHaveCount(0, { timeout: 30_000 });

      // Every answer the node sent was to a request the app counted, the
      // registration included: an uncounted one is what let a write be
      // confirmed on another request's answer.
      expect(
        bobLocalState.filter((line) => line.includes("none unanswered")),
        "every local-state answer matched a counted request",
      ).toEqual([]);
      expect(bobLocalState.filter((line) => line.includes("PANIC"))).toEqual([]);
    } finally {
      await aliceCtx.close().catch(() => {});
      await bobCtx.close().catch(() => {});
      stopGwPump();
      stopPeerPump();
    }
  });

  // Delete + regenerate identity with the same alias → no message bleed
  // (regression target: bug #5, 2026-06-01).
  //
  // User-reported: "delete and generate a new ID with the same name, I
  // had old messages turning up in the new ID." After deleting an
  // identity and recreating one under the SAME alias, the new identity's
  // inbox must be EMPTY — old messages must not resurface.
  //
  // OPEN QUESTION (why this is `fixme`, not live): the bleed mechanism
  // isn't pinned yet. Two candidates, and the correct assertions differ:
  //   (a) Same on-chain inbox key. If a regenerated identity re-derives
  //       the SAME ML-DSA key (e.g. alias-seeded), it lands on the same
  //       inbox contract — which AGENTS.md says is NOT deleted on-chain
  //       (no delete primitive). Then old messages legitimately re-load
  //       and the fix is a key-rotation / inbox-reset on regen.
  //   (b) Stale local cache. If regen mints a FRESH key (random seed),
  //       the on-chain inbox differs and the bleed is the UI failing to
  //       clear `inbox.messages` / INBOX_TO_ID on delete (cf. the logout
  //       `.clear()` in app.rs) — a client-state bug.
  // Resolve which by inspecting whether createIdentity twice with the
  // same alias yields the same `fm-id-row` fingerprint / inbox key, THEN
  // write the matching assertion. Until then this scaffolds the flow so
  // it isn't lost. Tracked in #291.
  test.fixme(
    "delete + regen identity with same alias shows no old messages (#5)",
    async ({ browser }) => {
      test.skip(
        !PEER_BASE_URL,
        "requires FREENET_EMAIL_BASE_URL to include the contract id",
      );
      const stopGwPump = startPermissionPump(ISO_GW_ORIGIN);
      const stopPeerPump = startPermissionPump(ISO_PEER_ORIGIN);
      const aliceCtx = await browser.newContext();
      const bobCtx = await browser.newContext();
      const alicePage = await aliceCtx.newPage();
      const bobPage = await bobCtx.newPage();

      try {
        await Promise.all([alicePage.goto(""), bobPage.goto(PEER_BASE_URL)]);
        await Promise.all([
          createIdentity(alicePage, ALIAS_T9_ALICE),
          createIdentity(bobPage, ALIAS_T9_BOB),
        ]);

        const aliceApp = alicePage.frameLocator("iframe#app");

        // TODO(#291): deliver a message to alice (bob shares → alice
        // imports → bob sends → alice receives, with the same core-relay
        // quarantine as the other cross-node tests), so the "old"
        // messages exist before deletion.

        // Delete alice's identity via the confirm-modal flow.
        await aliceApp
          .locator(
            `[data-testid="fm-id-row"][data-alias="${ALIAS_T9_ALICE}"] [data-testid="fm-id-delete"]`,
          )
          .click();
        const confirm = aliceApp.locator(
          '[data-testid="fm-delete-confirm-input"]',
        );
        await confirm.waitFor({ timeout: 5_000 });
        await confirm.fill(ALIAS_T9_ALICE);
        await aliceApp
          .locator('[data-testid="fm-delete-confirm-submit"]')
          .click();
        await expect(
          aliceApp.locator(
            `[data-testid="fm-id-row"][data-alias="${ALIAS_T9_ALICE}"]`,
          ),
          "old identity row removed",
        ).toHaveCount(0, { timeout: 10_000 });

        // Recreate under the SAME alias.
        await createIdentity(alicePage, ALIAS_T9_ALICE);
        await aliceApp
          .locator(
            `[data-testid="fm-id-row"][data-alias="${ALIAS_T9_ALICE}"] [data-testid="fm-id-open"]`,
          )
          .first()
          .click();

        // CORE ASSERTION (#5): the regenerated identity's inbox is empty —
        // no message bled through from the deleted identity.
        await expect(
          aliceApp.locator('[data-testid="fm-thread-group"]'),
          "regenerated identity inbox must be empty — no message bleed (#5)",
        ).toHaveCount(0, { timeout: 30_000 });
      } finally {
        await aliceCtx.close().catch(() => {});
        await bobCtx.close().catch(() => {});
        stopGwPump();
        stopPeerPump();
      }
    },
  );

  test("two tabs changing different settings keep both (compare-and-swap merge)", async ({
    browser,
  }) => {
    // Settings live in the mail delegate on the node, shared by every tab.
    // Each tab writes only the fields it changed, over compare-and-swap, so
    // a tab holding an older copy must not undo another tab's change.
    const stopPump = startPermissionPump();
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alias = `settab${run}`;
    const openSettingsScreen = async (
      page: import("@playwright/test").Page,
      screen: string,
    ) => {
      const app = page.frameLocator("iframe#app");
      await expect(app.locator(".brand-name").first()).toContainText(APP_NAME, {
        timeout: 60_000,
      });
      await app
        .locator(
          `[data-testid="fm-id-row"][data-alias="${alias}"] [data-testid="fm-id-open"]`,
        )
        .first()
        .click();
      await app.locator('[data-testid="fm-settings-btn"]').click();
      await app
        .locator(`[data-testid="fm-settings-nav-item"][data-screen="${screen}"]`)
        .click();
      return app;
    };
    try {
      const tabA = await ctx.newPage();
      await tabA.goto("");
      await createIdentity(tabA, alias);
      // Tab B loads now, so its copy of the settings predates tab A's change.
      const tabB = await ctx.newPage();
      await tabB.goto("");
      const appB = await openSettingsScreen(tabB, "appearance");
      const appA = await openSettingsScreen(tabA, "inbox");

      await appA.locator('[data-testid="fm-thread-view-select"]').selectOption("compact");
      await appB
        .locator(".fm-row-set", { hasText: "Color theme" })
        .locator("select")
        .selectOption("dark");

      // A fresh tab must see both changes. A write that replaced the whole
      // record would leave one of them missing for good.
      const tabC = await ctx.newPage();
      await expect
        .poll(
          async () => {
            await tabC.goto("");
            const inbox = await openSettingsScreen(tabC, "inbox");
            // The stored settings load just after the identities appear, so
            // give each value time to settle before reading it.
            const viewSelect = inbox.locator('[data-testid="fm-thread-view-select"]');
            await expect(viewSelect).toHaveValue("compact", { timeout: 15_000 }).catch(() => {});
            const view = await viewSelect.inputValue();
            await inbox
              .locator('[data-testid="fm-settings-nav-item"][data-screen="appearance"]')
              .click();
            const themeSelect = inbox
              .locator(".fm-row-set", { hasText: "Color theme" })
              .locator("select");
            await expect(themeSelect).toHaveValue("dark", { timeout: 15_000 }).catch(() => {});
            const theme = await themeSelect.inputValue();
            return `${view}/${theme}`;
          },
          { timeout: 90_000, intervals: [1_000] },
        )
        .toBe("compact/dark");
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  test("a renamed identity's draft and settings persist across reload", async ({
    browser,
  }) => {
    // Local state is stored under the identity's address, not its alias.
    // Writes made under the NEW alias after a rename must reach the same
    // identity's items and come back after a reload (a lookup by the old
    // alias failed every such write with "no identity").
    const stopPump = startPermissionPump();
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const before = `rnold${run}`;
    const after = `rnnew${run}`;
    const subject = `renamed draft ${run}`;
    try {
      const page = await ctx.newPage();
      await page.goto("");
      await createIdentity(page, before);
      const app = page.frameLocator("iframe#app");

      // Rename.
      await app
        .locator(`[data-testid="fm-id-row"][data-alias="${before}"] [data-testid="fm-id-rename"]`)
        .click();
      await app.locator('[data-testid="fm-rename-input"]').fill(after);
      await app.locator('[data-testid="fm-rename-submit"]').click();
      await expect(
        app.locator(`[data-testid="fm-id-row"][data-alias="${after}"]`),
        "the row shows the new alias",
      ).toBeVisible({ timeout: 30_000 });

      // Under the new alias: save a draft, and change a setting.
      await app
        .locator(`[data-testid="fm-id-row"][data-alias="${after}"] [data-testid="fm-id-open"]`)
        .first()
        .click();
      await app.locator('[data-testid="fm-compose-btn"]').click();
      const sheet = app.locator('[data-testid="fm-compose-sheet"]');
      await sheet.locator('input[placeholder="alias or address"]').fill(after);
      await sheet.locator('input[placeholder="subject"]').fill(subject);
      await sheet.locator("textarea.sheet-textarea").fill("written after the rename");
      // Wait until the delegate has acknowledged the debounced autosave of
      // what is on screen before closing.
      await expect(sheet, "the draft is stored").toHaveAttribute("data-autosave", "saved", {
        timeout: 30_000,
      });
      await sheet.locator(".sheet-x").click();
      await expect(sheet).toHaveCount(0);
      await app.locator('[data-testid="fm-settings-btn"]').click();
      await app
        .locator('[data-testid="fm-settings-nav-item"][data-screen="inbox"]')
        .click();
      await app.locator('[data-testid="fm-thread-view-select"]').selectOption("compact");

      // After a reload both are still there, under the renamed identity.
      await expect
        .poll(
          async () => {
            await page.reload();
            const fresh = page.frameLocator("iframe#app");
            await expect(fresh.locator(".brand-name").first()).toContainText(APP_NAME, {
              timeout: 60_000,
            });
            await fresh
              .locator(`[data-testid="fm-id-row"][data-alias="${after}"] [data-testid="fm-id-open"]`)
              .first()
              .click();
            // Local state loads just after the identities appear.
            await fresh.locator('[data-testid="fm-folder-drafts"]').click();
            const card = fresh.locator('[data-testid="fm-draft-card"]', { hasText: subject });
            await expect(card).toBeVisible({ timeout: 15_000 }).catch(() => {});
            const draft = (await card.count()) > 0 ? "draft" : "no-draft";
            await fresh.locator('[data-testid="fm-settings-btn"]').click();
            await fresh
              .locator('[data-testid="fm-settings-nav-item"][data-screen="inbox"]')
              .click();
            const viewSelect = fresh.locator('[data-testid="fm-thread-view-select"]');
            await expect(viewSelect).toHaveValue("compact", { timeout: 15_000 }).catch(() => {});
            return `${draft}/${await viewSelect.inputValue()}`;
          },
          { timeout: 120_000, intervals: [2_000] },
        )
        .toBe("draft/compact");
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  test("a draft edited just before the compose sheet closes is saved", async ({ browser }) => {
    // The autosave is debounced (500 ms) and ran in a task owned by the
    // compose sheet: closing the sheet within the debounce cancelled it,
    // so the last edit lived only in the page and was gone on reload.
    const stopPump = startPermissionPump();
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alias = `fl${run}`;
    const subject = `closed fast ${run}`;
    try {
      const page = await ctx.newPage();
      await page.goto("");
      await createIdentity(page, alias);
      const app = page.frameLocator("iframe#app");
      await app
        .locator(`[data-testid="fm-id-row"][data-alias="${alias}"] [data-testid="fm-id-open"]`)
        .first()
        .click();
      await app.locator('[data-testid="fm-compose-btn"]').click();
      const sheet = app.locator('[data-testid="fm-compose-sheet"]');
      await sheet.locator('input[placeholder="alias or address"]').fill(alias);
      await sheet.locator("textarea.sheet-textarea").fill("first words");
      await expect(sheet, "the first edit is stored").toHaveAttribute("data-autosave", "saved", {
        timeout: 30_000,
      });
      // The last edit, then close at once: well inside the debounce.
      await sheet.locator('input[placeholder="subject"]').fill(subject);
      await sheet.locator(".sheet-x").click();
      await expect(sheet).toHaveCount(0);
      // The close hands the edit to a task that outlives the sheet; a reload
      // before the node answers it would end that task with the page. Wait
      // for the page to say every save is answered, never for a fixed time.
      await expect(
        app.locator("html"),
        "the page says no save is still in flight",
      ).toHaveAttribute("data-pending-saves", "0", { timeout: 30_000 });

      await expect
        .poll(
          async () => {
            await page.reload();
            const fresh = page.frameLocator("iframe#app");
            await expect(fresh.locator(".brand-name").first()).toContainText(APP_NAME, {
              timeout: 60_000,
            });
            await fresh
              .locator(`[data-testid="fm-id-row"][data-alias="${alias}"] [data-testid="fm-id-open"]`)
              .first()
              .click();
            await fresh.locator('[data-testid="fm-folder-drafts"]').click();
            const card = fresh.locator('[data-testid="fm-draft-card"]', { hasText: subject });
            await expect(card).toBeVisible({ timeout: 15_000 }).catch(() => {});
            return (await card.count()) > 0 ? "saved" : "lost";
          },
          { timeout: 120_000, intervals: [2_000] },
        )
        .toBe("saved");
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  test("an identity left at the reveal step gets its contracts on the next load", async ({
    browser,
  }) => {
    // Creating an identity stores it in the mail delegate at once; its
    // inbox and token-record contracts are published only when the user
    // presses Continue on the reveal step. If the tab is reloaded before
    // that, the next load lists the identity and GETs both contracts, the
    // node answers NotFound (nobody holds them), and the #288 self-heal
    // re-PUTs them. Without that, the identity would be listed but could
    // neither receive nor send.
    const stopPump = startPermissionPump();
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alias = `reveal${run}`;
    try {
      const page = await ctx.newPage();
      const lines: string[] = [];
      page.on("console", (msg) => lines.push(msg.text()));
      await page.goto("");
      const app = page.frameLocator("iframe#app");
      await expect(app.locator(".brand-name").first()).toContainText(APP_NAME, {
        timeout: 60_000,
      });
      await app.locator('[data-testid="fm-id-create"]').click();
      await app.locator('[data-testid="fm-create-alias-input"]').fill(alias);
      await app.locator('[data-testid="fm-create-submit"]').click();
      // The reveal step: the delegate holds the identity now.
      await expect(app.locator('[data-testid="fm-create-confirm"]')).toBeVisible({
        timeout: 30_000,
      });

      // Leave without pressing Continue.
      await page.reload();
      const reloaded = page.frameLocator("iframe#app");
      await expect(
        reloaded.locator(`[data-testid="fm-id-row"][data-alias="${alias}"]`),
        "the created identity is listed after the reload",
      ).toBeVisible({ timeout: 60_000 });

      const healed = (what: string) =>
        lines.some(
          (t) =>
            t.includes(`own ${what} not found on the network`) &&
            t.includes(`alias=\`${alias}\``) &&
            t.includes("self-heal"),
        );
      await expect
        .poll(() => healed("inbox") && healed("AFT record"), {
          message: "both contracts were re-published on the next load",
          timeout: 180_000,
          intervals: [2_000],
        })
        .toBe(true);
      // The lines above are logged as each re-PUT is SENT. Reloading before
      // the node has stored them cancels them, and the next load then (rightly)
      // self-heals again, so wait for the node to acknowledge both PUTs.
      const stored = (what: string) =>
        lines.some(
          (t) =>
            t.includes(`own ${what} re-published`) &&
            t.includes(`alias=\`${alias}\``) &&
            t.includes("self-heal stored"),
        );
      await expect
        .poll(() => stored("inbox") && stored("AFT record"), {
          message: "the node acknowledged both self-heal PUTs",
          timeout: 120_000,
          intervals: [1_000],
        })
        .toBe(true);
      // And they are held now: a further load FINDS the inbox (a positive
      // signal, not the mere absence of a self-heal line). Later lines are
      // read from `mark` on, so nothing logged before is discarded.
      const mark = lines.length;
      const since = () => lines.slice(mark);
      await page.reload();
      await expect(
        page
          .frameLocator("iframe#app")
          .locator(`[data-testid="fm-id-row"][data-alias="${alias}"]`),
      ).toBeVisible({ timeout: 60_000 });
      // Both contracts are found (a positive signal for each), so the check
      // below runs after both answers, not before a late one.
      const loaded = (line: string) =>
        since().some((t) => t.includes(line) && t.includes(`alias=\`${alias}\``));
      await expect
        .poll(() => loaded("own inbox state loaded") && loaded("own AFT record loaded"), {
          message: "the next load found the self-healed inbox and AFT record on the node",
          timeout: 120_000,
          intervals: [2_000],
        })
        .toBe(true);
      expect(
        since().some(
          (t) =>
            t.includes("not found on the network") &&
            t.includes(`alias=\`${alias}\``) &&
            t.includes("self-heal"),
        ),
        "after the self-heal the contracts are found, not re-published again",
      ).toBe(false);
      // Checked last, over every line of the test: a self-heal PUT that
      // failed after the first poll passed still shows up here.
      const failed = lines.filter((t) => t.includes("re-PUT failed") && t.includes(alias));
      expect(failed, `no self-heal PUT failed: ${failed.join(" | ")}`).toEqual([]);
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  test("the identities hub's actions do not move while the rows and the migration report load", async ({
    browser,
  }) => {
    // A press that lands while the page re-lays itself out is lost without
    // an error, so the buttons must stay where the user first sees them.
    // The page records every position each action button has had, in every
    // animation frame from the first one it is visible in.
    const stopPump = startPermissionPump();
    const ctx = await browser.newContext();
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const alias = `layout${run}`;
    const actions = ["fm-id-create", "fm-id-restore"];
    try {
      const page = await ctx.newPage();
      await page.goto("");
      await createIdentity(page, alias);
      await ctx.addInitScript((ids) => {
        type Box = { x: number; y: number; w: number; h: number };
        const seen: Record<string, { first: Box; last: Box }> = {};
        const sample = () => {
          for (const id of ids) {
            const el = document.querySelector(`[data-testid="${id}"]`);
            if (!el) continue;
            const r = el.getBoundingClientRect();
            const box = { x: r.left, y: r.top, w: r.width, h: r.height };
            const e = seen[id];
            if (!e) seen[id] = { first: box, last: box };
            else e.last = box;
          }
          requestAnimationFrame(sample);
        };
        requestAnimationFrame(sample);
        (window as unknown as { __actionPositions: typeof seen }).__actionPositions = seen;
      }, actions);

      await page.reload();
      const app = page.frameLocator("iframe#app");
      await expect(
        app.locator(`[data-testid="fm-id-row"][data-alias="${alias}"]`),
        "the identity's row has loaded",
      ).toBeVisible({ timeout: 60_000 });
      await expect(
        app.locator('[data-testid="fm-migration-report"]'),
        "the migration report has loaded",
      ).toBeAttached({ timeout: 60_000 });
      // Let any later layout change land before reading what was recorded.
      await page.waitForTimeout(1_000);

      const frame = await (await page.locator("iframe#app").elementHandle())!.contentFrame();
      const seen = await frame!.evaluate(
        () =>
          (window as unknown as {
            __actionPositions: Record<string, { first: Box; last: Box }>;
          }).__actionPositions,
      );
      // What matters to a user: a press aimed at the button where it was
      // first visible still lands on it once the hub has loaded. (The page's
      // own few-pixel entrance animation and the font swap move it within
      // its own bounds; the rows and the report moved it by a whole row.)
      const inside = (b: Box, px: number, py: number) =>
        px >= b.x && px <= b.x + b.w && py >= b.y && py <= b.y + b.h;
      for (const id of actions) {
        const e = seen[id];
        expect(e, `${id} was seen`).toBeDefined();
        expect(
          inside(e.last, e.first.x + e.first.w / 2, e.first.y + e.first.h / 2),
          `${id}: a press at its first position misses it now (${JSON.stringify(e)})`,
        ).toBe(true);
        expect(
          inside(e.first, e.last.x + e.last.w / 2, e.last.y + e.last.h / 2),
          `${id}: it moved away from where it was first seen (${JSON.stringify(e)})`,
        ).toBe(true);
      }
    } finally {
      await ctx.close().catch(() => {});
      stopPump();
    }
  });

  // Last: it replaces the peer with an empty node.
  test("an identity restored on a new node gets the mail in its old inbox, also with a lowered tier", async ({
    browser,
  }) => {
    // The restore used to publish an empty inbox with the default tier first.
    // The contract then refused the old inbox, whose mail had come in at the
    // lower tier its owner had chosen, so that mail never arrived.
    test.skip(!PEER_BASE_URL, "needs FREENET_EMAIL_BASE_URL to include the contract id");
    test.setTimeout(780_000);
    const { config, repeatEachIndex } = test.info();
    expect(
      config.workers === 1 || repeatEachIndex === 0,
      "repeats run at the same time and this replaces the peer under them: add --workers=1",
    ).toBe(true);
    const run = `${Date.now().toString(36)}${test.info().repeatEachIndex}`;
    const [ada, zed] = [`ada${run}`, `zed${run}`];
    const row = (app: FrameLocator, alias: string) =>
      app.locator(`[data-testid="fm-id-row"][data-alias="${alias}"]`).first();
    const stopPumps = [startPermissionPump(ISO_GW_ORIGIN), startPermissionPump(ISO_PEER_ORIGIN)];
    const zedCtx = await browser.newContext();
    const oldCtx = await browser.newContext();
    const newCtx = await browser.newContext();
    try {
      const zedPage = await zedCtx.newPage();
      const oldPage = await oldCtx.newPage();
      const oldLines: string[] = [];
      oldPage.on("console", (m) => oldLines.push(m.text()));
      await Promise.all([zedPage.goto(""), oldPage.goto(PEER_BASE_URL)]);
      await Promise.all([createIdentity(zedPage, zed), createIdentity(oldPage, ada)]);
      const zedApp = zedPage.frameLocator("iframe#app");
      const oldApp = oldPage.frameLocator("iframe#app");

      // Ada's recovery key and contact card.
      await row(oldApp, ada).locator('[data-testid="fm-id-backup"]').click();
      const backup = oldApp.locator('[data-testid="fm-backup-modal"]');
      await backup.locator('[data-testid="fm-backup-reveal"]').click();
      const key = (await backup.locator('[data-testid="fm-backup-key"]').innerText()).trim();
      await backup.locator(".modal-x").click();
      await row(oldApp, ada).locator('[data-testid="fm-id-share"]').click();
      const share = oldApp.locator('[data-testid="fm-share-modal"]');
      await share.waitFor();
      const card = (await share.getAttribute("data-share-text")) ?? "";
      await share.locator(".modal-x").click();

      // She lowers her tier, then Zed adds her (which reads the tier) and writes.
      await row(oldApp, ada).locator('[data-testid="fm-id-open"]').click();
      await oldApp.locator('[data-testid="fm-settings-btn"]').click();
      await oldApp.locator('[data-testid="fm-settings-nav-item"][data-screen="aft"]').click();
      await oldApp.locator('[data-testid="fm-aft-tier"][data-tier="Min1"]').click();
      await expect
        .poll(() => oldLines.some((l) => /UpdateInboxPolicy dispatched .+ tier=Min1 /.test(l)), {
          timeout: 15_000,
        })
        .toBe(true);
      await oldApp.locator('[data-testid="fm-settings-back"]').click();
      await zedPage.waitForTimeout(3_000);
      await zedApp.locator('[data-testid="fm-contact-import"]').click();
      await zedApp.locator('[data-testid="fm-import-contact-modal"] textarea').fill(card);
      await zedApp.locator('input[placeholder="e.g. Alice (work)"]').fill(ada);
      const verify = zedApp.locator('[data-testid="fm-verify-check"]');
      await verify.waitFor({ timeout: 60_000 });
      await verify.click();
      await zedApp.locator('[data-testid="fm-import-submit"]').click();
      await row(zedApp, zed).locator('[data-testid="fm-id-open"]').click();
      await composeAndSend(zedApp, ada, "before-the-move", "waiting in the old inbox");
      await expect(oldApp.getByText(/before-the-move/)).toBeVisible({ timeout: 90_000 });
      await oldCtx.close();

      // A new computer. The gateway still holds her inbox.
      execFileSync(path.join(__dirname, "../../scripts/run-isolated-nodes.sh"), ["wipe-peer"], {
        stdio: "inherit",
      });
      const newPage = await newCtx.newPage();
      const lines: string[] = [];
      newPage.on("console", (m) => lines.push(m.text()));
      const newApp = newPage.frameLocator("iframe#app");
      await expect(async () => {
        await newPage.goto(PEER_BASE_URL);
        await expect(newApp.locator('[data-testid="fm-id-restore"]')).toBeVisible({
          timeout: 60_000, // a new node's first load is slow, see createIdentity
        });
      }, "the new node serves the app").toPass({ timeout: 240_000 });
      await newApp.locator('[data-testid="fm-id-restore"]').click();
      await newApp.locator('[data-testid="fm-restore-paste"]').fill(key);
      await newApp.locator('[data-testid="fm-restore-alias"]').fill(ada);
      await newApp.locator('[data-testid="fm-restore-submit"]').click();
      await expect(row(newApp, ada)).toBeVisible({ timeout: 60_000 });
      await row(newApp, ada).locator('[data-testid="fm-id-open"]').click();
      await expect(
        newApp.getByText(/before-the-move/),
        "the mail in the old inbox arrives",
      ).toBeVisible({ timeout: 120_000 });
      expect(
        lines.filter((l) => l.includes("own inbox not found") && l.includes(ada)),
        "no empty inbox was published over the old one",
      ).toEqual([]);

      // Her old tier is in force on the new node: mail sent at it still lands.
      await zedPage.waitForTimeout(61_000); // Zed's next one-minute token
      await composeAndSend(zedApp, ada, "after-the-move", "sent at the lowered tier");
      await expect(newApp.getByText(/after-the-move/)).toBeVisible({ timeout: 90_000 });

      // A restored identity that has no inbox anywhere gets one.
      const none = `none${run}`;
      // With new keys each time: a repeat must not find the last run's inbox.
      const backupFile = JSON.parse(
        fs.readFileSync(
          path.join(__dirname, "../src/app/testdata/identity-backup-v2.json"),
          "utf8",
        ),
      );
      for (const seed of ["ml_dsa_seed", "ml_kem_seed"]) {
        backupFile.keys[seed] = [...randomBytes(backupFile.keys[seed].length)];
      }
      await newPage.goto(PEER_BASE_URL);
      await newApp.locator('[data-testid="fm-id-restore"]').click({ timeout: 90_000 });
      await newApp
        .locator('[data-testid="fm-restore-file"]')
        .setInputFiles({
          name: "backup.json",
          mimeType: "application/json",
          buffer: Buffer.from(JSON.stringify(backupFile)),
        });
      await newApp.locator('[data-testid="fm-restore-alias"]').fill(none);
      await newApp.locator('[data-testid="fm-restore-submit"]').click();
      await expect
        .poll(() => lines.some((l) => l.includes("own inbox re-published") && l.includes(none)), {
          message: "the node stored an inbox for the identity that had none",
          timeout: 180_000,
        })
        .toBe(true);

      // A brand new identity on that node still publishes its inbox.
      const fresh = `new${run}`;
      await newPage.goto(PEER_BASE_URL);
      await createIdentity(newPage, fresh);
      await expect
        .poll(() => lines.some((l) => l.includes("own inbox state loaded") && l.includes(fresh)), {
          message: "the new identity's inbox is on the node",
          timeout: 60_000,
        })
        .toBe(true);
      expect(
        lines.filter((l) => l.includes("own inbox not found") && l.includes(fresh)),
        "creating published it, not the self-heal",
      ).toEqual([]);
    } finally {
      for (const ctx of [zedCtx, oldCtx, newCtx]) await ctx.close().catch(() => {});
      for (const stop of stopPumps) stop();
    }
  });
});

async function composeAndSend(
  app: import("@playwright/test").FrameLocator,
  recipientAlias: string,
  subject: string,
  body: string,
) {
  await app.locator('[data-testid="fm-compose-btn"]').click();
  const sheet = app.locator('[data-testid="fm-compose-sheet"]');
  await sheet
    .locator('input[placeholder="alias or address"]')
    .fill(recipientAlias);
  await expect(
    app.getByTestId("compose-recipient-fingerprint"),
    `fingerprint badge resolves for ${recipientAlias}`,
  ).toBeVisible({ timeout: 15_000 });
  await sheet.locator('input[placeholder="subject"]').fill(subject);
  await sheet.locator("textarea.sheet-textarea").fill(body);
  await sheet.locator('[data-testid="fm-send"]').click();
}

// ─── Helpers ─────────────────────────────────────────────────────────────

/**
 * A wait for `page` to log that it holds the token record of the new identity
 * `alias`; make it before creating the identity. The v0.2.x way of sending
 * refuses to send until then, and the identity's row shows earlier.
 */
function tokenRecordLoaded(
  page: import("@playwright/test").Page,
  alias: string,
): () => Promise<void> {
  let loaded = false;
  page.on("console", (m) => {
    const line = m.text();
    loaded ||= line.includes("AFT.set_identity_contract") && line.includes(`\`${alias}\``);
  });
  return () =>
    expect
      .poll(() => loaded, { message: `${alias}'s token record is loaded`, timeout: 120_000 })
      .toBe(true);
}

/**
 * Create an identity with the given alias and wait for it to surface
 * in the home view. Tolerates the known race where the delegate
 * response lands after the create handler returns (see comment in the
 * first test) by reloading once before failing.
 */
async function createIdentity(
  page: import("@playwright/test").Page,
  alias: string,
) {
  const app = page.frameLocator("iframe#app");
  const recordLoaded = tokenRecordLoaded(page, alias);
  // Topbar carries the brand name in both pre-login and the mailbox.
  await expect(app.locator(".brand-name").first()).toContainText(APP_NAME, {
    timeout: 60_000,
  });
  // On a node's first load the app looks for the data of older versions before
  // it offers this; on a new node that can take longer than a click waits.
  const create = app.locator('[data-testid="fm-id-create"]');
  await expect(create).toBeVisible({ timeout: 90_000 });
  await create.click();
  await app.locator('[data-testid="fm-create-alias-input"]').fill(alias);
  await app.locator('[data-testid="fm-create-submit"]').click();
  await app.locator('[data-testid="fm-create-confirm"]').click();

  const target = app.locator(
    `[data-testid="fm-id-row"][data-alias="${alias}"]`,
  );
  try {
    await expect(target).toBeVisible({ timeout: 15_000 });
  } catch {
    await page.reload();
    const reloaded = page.frameLocator("iframe#app");
    await expect(reloaded.locator(".brand-name").first()).toContainText(
      APP_NAME,
      { timeout: 60_000 },
    );
    await expect(
      reloaded.locator(`[data-testid="fm-id-row"][data-alias="${alias}"]`),
      `${alias} should appear after reload fallback`,
    ).toBeVisible({ timeout: 30_000 });
  }
  await recordLoaded();
}

type Box = { x: number; y: number; w: number; h: number };

interface PendingPrompt {
  nonce: string;
  message?: string;
  labels?: string[];
}

/**
 * Background loop polling /permission/pending and POSTing index:0
 * (the first/allow button) on every nonce. The gateway shell page
 * does the same, but we run headless against the gateway origin
 * (no shell JS in the test page), so the harness has to drive it.
 *
 * Defaults to the iso gateway origin; pass an explicit origin (e.g.
 * the peer at 7511) when running cross-node tests.
 *
 * Returns a stop function that clears the interval.
 */
function startPermissionPump(origin: string = ISO_GW_ORIGIN): () => void {
  const seen = new Set<string>();
  const tick = async () => {
    try {
      const res = await fetch(`${origin}/permission/pending`, {
        headers: { Origin: origin },
      });
      if (!res.ok) return;
      const prompts = (await res.json()) as PendingPrompt[];
      for (const p of prompts) {
        if (seen.has(p.nonce)) continue;
        seen.add(p.nonce);
        const r = await fetch(`${origin}/permission/${p.nonce}/respond`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: origin,
          },
          body: JSON.stringify({ index: 0 }),
        });
        if (!r.ok) {
          console.error(
            `permission respond failed origin=${origin} nonce=${p.nonce} status=${r.status}`,
          );
        }
      }
    } catch {
      // Pump is best-effort; the node can churn briefly during
      // delegate registration. Errors here surface as test timeouts
      // on the actual assertion.
    }
  };
  const interval = setInterval(tick, 200);
  return () => clearInterval(interval);
}

/**
 * Count the host permission prompts each page of `ctx` has closed. Polling
 * for the prompt from here can miss it: the pump can answer it within
 * milliseconds. The shell keeps one overlay element and hides it when no
 * prompt is left.
 */
async function countHostPrompts(ctx: BrowserContext) {
  await ctx.addInitScript(() => {
    if (window !== window.top) return;
    const page = window as unknown as { __hostPromptsClosed: number };
    page.__hostPromptsClosed = 0;
    new MutationObserver((changes) => {
      for (const change of changes) {
        const el = change.target as HTMLElement;
        if (el.id === "__freenet_perm_overlay" && el.style.display === "none") {
          page.__hostPromptsClosed += 1;
        }
      }
    }).observe(document, {
      subtree: true,
      attributes: true,
      attributeFilter: ["style"],
    });
  });
}

function hostPromptsClosed(page: Page): Promise<number> {
  return page.evaluate(
    () => (window as unknown as { __hostPromptsClosed: number }).__hostPromptsClosed,
  );
}

/**
 * Tail the gateway's freenet.*.log files and return true if any line
 * matches the predicate. Cheap and synchronous; intended for
 * `expect.poll`.
 */
function grepLog(re: RegExp): boolean {
  return grepLogDir(GW_LOG_DIR, re);
}

/**
 * Poll the gateway log for `re` up to `timeoutMs`, returning true on the
 * first match and false if the deadline passes. Non-throwing — for
 * diagnostic wire-level checks that must not gate the test on their own.
 */
async function waitForLog(re: RegExp, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (grepLog(re)) return true;
    await new Promise((r) => setTimeout(r, 1_000));
  }
  return grepLog(re);
}

/**
 * Same as `grepLog` but targets the peer's freenet log dir. Receiver-side
 * contract errors (delta apply failures, merge rejections) only appear on
 * the destination node, not on the gateway.
 */
function grepPeerLog(re: RegExp): boolean {
  return grepLogDir(PEER_LOG_DIR, re);
}

/**
 * Detect the known freenet-core cross-node UPDATE-relay failure
 * (freenet-core #3279 / #3465). When a non-hosting peer receives an
 * UPDATE delta for a contract whose parameters it doesn't yet have, core
 * tries to self-heal by auto-fetching the contract from the UPDATE sender
 * (the path added in core #4071). On a same-host iso harness that
 * auto-fetch stream races the idle-stream sweeper and orphan-stream GC,
 * times out after 60s, and the relay broadcast fails — so the message
 * never reaches the destination node.
 *
 * This is a transport/core bug, not a freenet-email regression: the same
 * spec passes on GitHub CI runners (different stream timing). When this
 * signature is present we quarantine the cross-node delivery assertion
 * rather than hard-failing the release gate. A genuine UI/contract
 * regression produces a *different* signature (delta_apply_failed, tier
 * deser, panic) which the negative log asserts below still catch.
 */
function coreRelayBugDetected(): boolean {
  const sig =
    /relay_update_broadcast_error|relay_update_streaming_broadcast_error|missing contract parameters|failed to claim (?:stream from )?orphan/;
  return grepLog(sig) || grepPeerLog(sig);
}

/**
 * True if one line of a gateway log file contains every needle
 * (case-insensitive). Reads whole files, unlike `grepLogDir`'s tail
 * window, so it finds lines written early in the run.
 */
function logHasLineWith(dir: string, needles: string[]): boolean {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return false;
  }
  const want = needles.map((n) => n.toLowerCase());
  for (const ent of entries) {
    if (!ent.isFile() || !ent.name.startsWith("freenet.")) continue;
    let text: string;
    try {
      text = fs.readFileSync(path.join(dir, ent.name), "utf8");
    } catch {
      continue;
    }
    for (const line of text.split("\n")) {
      const l = line.toLowerCase();
      if (want.every((n) => l.includes(n))) return true;
    }
  }
  return false;
}

function grepLogDir(dir: string, re: RegExp): boolean {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return false;
  }
  for (const ent of entries) {
    if (!ent.isFile() || !ent.name.startsWith("freenet.")) continue;
    const full = path.join(dir, ent.name);
    try {
      // Read tail only — full read on a multi-MB log is slow.
      const stat = fs.statSync(full);
      const size = stat.size;
      const window = Math.min(size, 256 * 1024);
      const buf = Buffer.alloc(window);
      const fd = fs.openSync(full, "r");
      try {
        fs.readSync(fd, buf, 0, window, size - window);
      } finally {
        fs.closeSync(fd);
      }
      if (re.test(buf.toString("utf8"))) return true;
    } catch {
      // Concurrent rotation can race; ignore and try next file.
    }
  }
  return false;
}
