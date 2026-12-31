import { test, expect } from "@playwright/test";
import { APP_NAME } from "./app-name";

// Production liveness check.
//
// This spec runs against a *deployed* `use-node` webapp served through
// a Freenet gateway. Unlike `email-app.spec.ts`, which assumes the
// offline `example-data,no-sync` build with pre-seeded mock
// identities, the production build starts with an empty identity list
// and requires a running Freenet node to do anything useful. That
// means we can't exercise compose, send, or multi-inbox delivery from
// Playwright alone — the real end-to-end round trip is covered by
// `inbox-v2-live.spec.ts` and the manual checklist in
// AGENTS.md §"End-to-end testing".
//
// What this spec IS for: proving that the publish pipeline
// (`compress-webapp` → `sign-webapp` → `publish-email` → gateway
// routing) produced a webapp that a browser can load, mount, render
// the login screen for, *and* loaded its bundled stylesheets. It is
// the fastest check that catches the "did we corrupt bytes along the
// way" class of failures and the "vendored asset path regressed" class
// without needing a node, identities, or contract state.
//
// baseURL is read from FREENET_EMAIL_BASE_URL by playwright.config.ts
// and pointed at the deployed gateway URL by
// `scripts/smoke-test-production.sh`.

// Skip the whole suite outside of `scripts/smoke-test-production.sh`.
// The offline dev server used by CI (`dx serve` with example-data,no-sync
// on :8082) does not wrap the webapp in the freenetBridge iframe shell,
// so the iframe-targeted assertions below would always fail there. The
// only intended runner is the smoke-test script, which sets
// FREENET_EMAIL_BASE_URL to the deployed gateway URL.
test.describe("Production liveness", () => {
  test.skip(
    !process.env.FREENET_EMAIL_BASE_URL ||
      !process.env.FREENET_EMAIL_BASE_URL.includes("/v1/contract/web/"),
    "production-liveness only runs against a deployed gateway URL " +
      "(set FREENET_EMAIL_BASE_URL=http://<host>:7509/v1/contract/web/<id>/ " +
      "or use scripts/smoke-test-production.sh)",
  );

  test("webapp loads, renders the login screen, and styles apply", async ({
    page,
  }) => {
    // Capture console errors so we can fail loud on CSP violations,
    // missing assets, or WASM panics that would otherwise silently
    // degrade the UI.
    const consoleErrors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });

    // Use "" so the baseURL is used verbatim (including the
    // /v1/contract/web/<id>/ path). page.goto("/") would resolve
    // against the baseURL's origin only and land on the node
    // dashboard at port 7509's root, not the webapp.
    await page.goto("");

    // The Freenet gateway wraps every webapp in a `freenetBridge`
    // iframe shell (id="app", src=`?__sandbox=1`). The actual Dioxus
    // app mounts inside that iframe, so all assertions target the
    // iframe content via frameLocator, not the top-level page.
    const app = page.frameLocator("iframe#app");

    // The `.brand-name` chip in LoginHeader carries APP_NAME and is
    // the first user-visible proof that WASM loaded and the app's
    // root component mounted successfully. (The h1 was repurposed to
    // "Your identities" in the #57 login redesign.)
    const brand = app.locator(".brand-name").first();
    await expect(brand).toContainText(APP_NAME, { timeout: 60_000 });

    // The "Create new identity" link is rendered by `CreateLinks` when
    // the user has no identified state, which is the initial state on
    // a fresh production build (no localStorage, no mock seeding).
    await expect(app.getByText("Create new identity")).toBeVisible({
      timeout: 10_000,
    });

    // The login h1 uses the `display lg italic` family from
    // vendor/css/typography.css (Fraunces italic, weight 400).
    // A different weight means the vendored stylesheet failed to
    // load (CSP block, missing file, path regression).
    const heading = app.locator("h1.display").first();
    await expect(heading).toContainText("Your identities");
    const fontStyle = await heading.evaluate(
      (el) => getComputedStyle(el).fontStyle,
    );
    expect(
      fontStyle,
      "login h1 uses `display lg italic`. fontStyle != 'italic' means " +
        "vendor/css/typography.css did not load (CSP/asset regression).",
    ).toBe("italic");

    // Fail on any console error. CSP-blocked assets and WASM errors
    // both surface here, so this is the cheapest catch-all for the
    // class of regressions that don't break the DOM but break the UX.
    //
    // Known-noise allowlist: the Dioxus wasm-bindgen onerror shim
    // calls __wbg_filename_… on the browser's WebSocket ErrorEvent,
    // which has no `filename` property in Chromium / mobile-Chrome.
    // Filed as a UI bug (see issue tracker); ignore it here so the
    // smoke test stays meaningful for CSP/asset regressions.
    const KNOWN_NOISE = [
      /wasm-bindgen: imported JS function that was not marked as `catch` threw an error: expected a string argument, found undefined/,
    ];
    const unexpected = consoleErrors.filter(
      (e) => !KNOWN_NOISE.some((re) => re.test(e)),
    );
    expect(
      unexpected,
      `unexpected console errors:\n  ${unexpected.join("\n  ")}`,
    ).toEqual([]);
  });
});
