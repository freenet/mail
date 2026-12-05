import { test, expect, Page } from "@playwright/test";
import { APP_NAME } from "./app-name";

// Guards freenet/mail#388 at runtime in the browser accessibility tree:
// icon-only, symbol-only (e.g. "✕", U+2715 -> "Button Symbol 2715" in NVDA),
// and empty switch buttons must expose a meaningful accessible name with real
// words, not a raw glyph or empty string.

async function waitForApp(page: Page) {
  await page
    .locator('.brand-name, [data-testid="fm-app"]')
    .first()
    .waitFor({ timeout: 60_000 });
  await expect(page.locator(".brand-name").first()).toContainText(APP_NAME);
}

async function openNav(page: Page) {
  const burger = page.locator('[data-testid="fm-hamburger"]');
  if (await burger.isVisible().catch(() => false)) {
    await burger.click();
    await page.locator('[data-testid="fm-compose-btn"]').waitFor({ state: "visible" });
  }
}

// Assert every visible button / switch / role="button" control on screen
// (excluding transient auto-dismissing toasts, which are tested explicitly)
// has a computed accessible name containing at least one ASCII letter or digit.
async function expectAllVisibleButtonsNamed(page: Page, surface: string) {
  const locator = page.locator(
    'button:visible:not(.toast-dismiss), [role="button"]:visible, [role="switch"]:visible',
  );
  const handles = await locator.all();
  expect(handles.length, `${surface}: expected visible buttons`).toBeGreaterThan(0);
  for (let i = 0; i < handles.length; i++) {
    const btn = handles[i];
    const meta = await btn
      .evaluate((el) => {
        const tid = el.getAttribute("data-testid") || "";
        const cls = el.className || "";
        const txt = (el.textContent || "").trim().slice(0, 40);
        return `testid="${tid}" class="${cls}" text="${txt}"`;
      })
      .catch(() => `index=${i}`);
    await expect(
      btn,
      `${surface}: button #${i} (${meta}) must have a word-bearing accessible name`,
    ).toHaveAccessibleName(/[A-Za-z0-9]/);
  }
}

test.describe("Button accessible names (freenet/mail#388)", () => {
  test("pre-login identity actions, contacts delete button, and modal close buttons have accessible names", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    // Wait for both identity rows and contact rows before auditing the pre-login screen.
    const row = page.locator('[data-testid="fm-id-row"][data-alias="address1"]');
    await expect(row).toBeVisible();
    const contactRemove = page.locator('[data-testid="contact-remove"]').first();
    await expect(contactRemove).toBeVisible();

    // Every visible button on the pre-login identities & contacts screen is named.
    await expectAllVisibleButtonsNamed(page, "identities and contacts");

    // Identity row icon buttons identify the identity they act on.
    await expect(row.locator('[data-testid="fm-id-rename"]')).toHaveAccessibleName("Rename address1");
    await expect(row.locator('[data-testid="fm-id-backup"]')).toHaveAccessibleName(
      "Back up address1's recovery key",
    );
    await expect(row.locator('[data-testid="fm-id-share"]')).toHaveAccessibleName(
      "Share address1's address",
    );
    await expect(row.locator('[data-testid="fm-id-delete"]')).toHaveAccessibleName("Delete address1");

    // Contacts section: delete-contact button announces "Remove contact <alias>", not "✕" / Symbol 2715.
    await expect(contactRemove).toHaveAccessibleName(/^Remove contact .+/);

    // Backup key modal close button (use synthetic click on .modal-x because
    // mobile-chrome stacks pre-login rows behind the modal header; see email-app.spec.ts).
    await row.locator('[data-testid="fm-id-backup"]').click();
    const backupModal = page.locator('[data-testid="fm-backup-modal"]');
    await expect(backupModal).toBeVisible();
    await expect(backupModal.locator(".modal-x")).toHaveAccessibleName("Close dialog");
    await expectAllVisibleButtonsNamed(page, "backup key modal");
    await backupModal.locator(".modal-x").dispatchEvent("click");
    await expect(backupModal).toHaveCount(0);

    // Share address modal close button.
    await row.locator('[data-testid="fm-id-share"]').click();
    const shareModal = page.locator('[data-testid="fm-share-modal"]');
    await expect(shareModal).toBeVisible();
    await expect(shareModal.locator(".modal-x")).toHaveAccessibleName("Close dialog");
    await expectAllVisibleButtonsNamed(page, "share modal");
    await shareModal.locator(".modal-x").dispatchEvent("click");
    await expect(shareModal).toHaveCount(0);

    // Import contact modal close button, then import an unverified contact to exercise VerifyContactModal.
    await page.locator('[data-testid="fm-contact-import"]').click();
    const importModal = page.locator('[data-testid="fm-import-contact-modal"]');
    await expect(importModal).toBeVisible();
    await expect(importModal.locator(".modal-x")).toHaveAccessibleName("Close dialog");
    await expectAllVisibleButtonsNamed(page, "import contact modal");
    await importModal.locator("textarea").fill("5kKKaNuU8RXkbZH1J1pzkRRJiGqYJqFFR5rsTBHpAk2y");
    await importModal.locator('input[placeholder="e.g. Alice (work)"]').fill("echo-a11y");
    await importModal.locator('[data-testid="fm-import-submit"]').click();
    await expect(importModal).toHaveCount(0);

    // Verify contact modal close button + new contact's delete button label.
    const importedRow = page.locator('[data-testid="contact-row"][data-alias="echo-a11y"]');
    await expect(importedRow).toBeVisible({ timeout: 5_000 });
    await expect(importedRow.locator('[data-testid="contact-remove"]')).toHaveAccessibleName(
      "Remove contact echo-a11y",
    );
    await importedRow.locator('[data-testid="fm-contact-verify"]').click();
    const verifyModal = page.locator('[data-testid="fm-verify-contact-modal"]');
    await expect(verifyModal).toBeVisible({ timeout: 5_000 });
    await expect(verifyModal.locator(".modal-x")).toHaveAccessibleName("Close dialog");
    await expectAllVisibleButtonsNamed(page, "verify contact modal");
    await verifyModal.locator(".modal-x").dispatchEvent("click");
    await expect(verifyModal).toHaveCount(0);
  });

  test("mailbox topbar, compose sheet close, toast dismiss, and all settings tabs and switches have accessible names", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForApp(page);

    await page
      .locator('[data-testid="fm-id-row"][data-alias="address1"] [data-testid="fm-id-open"]')
      .click();
    await page.locator('[data-testid="fm-app"]').waitFor({ timeout: 10_000 });

    // Explicit topbar icon-button accessible names.
    await expect(page.locator('[data-testid="fm-settings-btn"]')).toHaveAccessibleName("Settings");
    const burger = page.locator('[data-testid="fm-hamburger"]');
    if (await burger.isVisible().catch(() => false)) {
      await expect(burger).toHaveAccessibleName("Menu");
    }
    await expectAllVisibleButtonsNamed(page, "mailbox inbox");

    // Compose sheet close button.
    await openNav(page);
    await page.locator('[data-testid="fm-compose-btn"]').click();
    const sheet = page.locator('[data-testid="fm-compose-sheet"]');
    await expect(sheet).toBeVisible();
    await expect(sheet.locator(".sheet-x")).toHaveAccessibleName("Close");
    await expectAllVisibleButtonsNamed(page, "compose sheet");
    await sheet.locator(".sheet-x").click();
    await expect(sheet).toHaveCount(0);

    // Send an offline message to exercise ToastView's dismiss button accessible name.
    await openNav(page);
    await page.locator('[data-testid="fm-compose-btn"]').click();
    await expect(sheet).toBeVisible();
    await sheet.locator('input[placeholder="alias or address"]').fill("address2");
    await sheet.locator('input[placeholder="subject"]').fill("A11y toast check");
    await sheet.locator("textarea.sheet-textarea").fill("Checking toast dismiss accessible name.");
    await sheet.locator('[data-testid="fm-send"]').click();
    await expect(sheet).toHaveCount(0);

    const toast = page.locator('[data-testid="fm-toast"]').first();
    await expect(toast).toBeVisible({ timeout: 5_000 });
    await expect(toast.locator(".toast-dismiss")).toHaveAccessibleName("Dismiss");
    await toast.locator(".toast-dismiss").click();
    await expect(toast).toHaveCount(0);

    // Settings screens: visit all 8 tabs and assert every role="switch" button
    // and every visible button has a word-bearing accessible name.
    await page.locator('[data-testid="fm-settings-btn"]').click();
    await expect(page.locator(".fm-set-nav")).toBeVisible();

    const tabs: Array<[string, string[]]> = [
      ["account", ["Append signature to new messages"]],
      ["privacy", ["Require known key to send", "Hide unsigned messages"]],
      ["aft", ["Accept verified senders without tokens"]],
      ["inbox", ["Show drafts in Inbox", "Hold messages with unknown keys"]],
      ["contacts", []],
      ["address", []],
      ["appearance", ["Subjects in serif", "Group messages into threads"]],
      ["advanced", ["Use custom relay"]],
    ];

    for (const [slug, expectedSwitches] of tabs) {
      const navItem = page.locator(
        `[data-testid="fm-settings-nav-item"][data-screen="${slug}"]`,
      );
      await navItem.click();
      await expect(navItem).toHaveClass(/is-active/);
      for (const switchName of expectedSwitches) {
        await expect(
          page.getByRole("switch", { name: switchName, exact: true }),
          `settings:${slug} switch "${switchName}"`,
        ).toBeVisible();
      }
      await expectAllVisibleButtonsNamed(page, `settings:${slug}`);
    }
  });
});
