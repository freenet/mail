import { test, expect } from "@playwright/test";
import { TID } from "./testids";

// The "still in development" notice: on the identity list and in the inbox,
// leaves the layout usable, and stays away once dismissed.
test.describe("Development notice", () => {
  test.skip(
    !!process.env.FREENET_EMAIL_BASE_URL?.includes("/v1/contract/web/"),
    "runs against the offline example-data build",
  );

  const notice = `[data-testid="${TID.fmDevNotice}"]`;
  const dismiss = `[data-testid="${TID.fmDevNoticeDismiss}"]`;
  const open = `[data-testid="${TID.fmIdRow}"][data-alias="address1"] [data-testid="${TID.fmIdOpen}"]`;

  test("shows on both screens and sits between the top bar and the content", async ({
    page,
  }) => {
    await page.goto("/");
    await expect(page.locator(notice)).toContainText(
      "Freenet Mail is still in development. Please don't use it for anything sensitive yet.",
      { timeout: 60_000 },
    );

    await page.locator(open).click();
    await page.locator(`[data-testid="${TID.fmApp}"]`).waitFor();
    await expect(page.locator(notice)).toBeVisible();
    const box = async (sel: string) => (await page.locator(sel).boundingBox())!;
    const bar = await box(".fm-app > .topbar");
    const note = await box(notice);
    const main = await box(".fm-app > .main");
    expect(note.y).toBeGreaterThanOrEqual(bar.y + bar.height - 1);
    expect(main.y).toBeGreaterThanOrEqual(note.y + note.height - 1);
    expect(main.y + main.height).toBeLessThanOrEqual(
      page.viewportSize()!.height + 1,
    );
  });

  test("dismissing it on one screen dismisses it on the other", async ({
    page,
  }) => {
    await page.goto("/");
    await page.locator(dismiss).click({ timeout: 60_000 });
    await expect(page.locator(notice)).toHaveCount(0);
    await page.locator(open).click();
    await page.locator(`[data-testid="${TID.fmApp}"]`).waitFor();
    await expect(page.locator(notice)).toHaveCount(0);
  });
});
