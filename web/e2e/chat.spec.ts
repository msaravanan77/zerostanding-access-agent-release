// Same request, two users, through the real sign-in form and chat page.
// Records what the page showed (broker decision, rule, grant id) in e2e/output/<user>.json so audit_match.py can
// compare it with the broker's own audit rows. Demo passwords come from the deploy's local secrets file, never the repo.
import { test, expect, type Page } from "@playwright/test";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const MESSAGE = "Give me EC2 describe for 15 minutes.";
const home = join(process.env.ZS_HOME || join(homedir(), ".zerostanding"), process.env.ZS_STACK || "zs");
const passwords: Record<string, string> = JSON.parse(readFileSync(join(home, "secrets.json"), "utf8")).users;
const out = join(import.meta.dirname, "output");

async function signInAndAsk(page: Page, user: string) {
  await page.goto("/");
  await page.getByLabel("Username").fill(user);
  await page.getByLabel("Password").fill(passwords[user]);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByTestId("signed-in-as")).toContainText(user);
  const started = new Date(Date.now() - 2000).toISOString().slice(0, 19);
  await page.getByLabel("Message").fill(MESSAGE);
  await page.getByRole("button", { name: "Send" }).click();
  const decision = page.getByTestId("broker-decision").last();
  await expect(decision).toBeVisible({ timeout: 90_000 });
  await expect(page.getByRole("button", { name: "Send" })).toBeVisible({ timeout: 90_000 }); // turn finished
  const text = (await decision.innerText()).replace(/\s+/g, " ").trim();
  const reply = (await page.locator(".msg.assistant .rich").last().innerText()).trim();
  return { started, text, reply };
}

function record(user: string, data: object) {
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, `${user}.json`), JSON.stringify({ user, message: MESSAGE, ...data }, null, 2));
}

test("bob (EC2 entitlement) is granted, with a key card from the broker's grant id", async ({ page }) => {
  const r = await signInAndAsk(page, "bob");
  expect(r.text).toMatch(/granted/i);
  const grant = r.text.match(/g-[0-9a-f]{12}/)?.[0];
  expect(grant).toBeTruthy();
  await expect(page.getByTestId("key-ready")).toContainText(grant!);
  await page.screenshot({ path: join(out, "bob-granted.png"), fullPage: true });
  record("bob", { ...r, decision: "granted", rule: "", grant_id: grant });
});

test("alice (no EC2 entitlement) is denied by the broker with R1/R6, and gets no key card", async ({ page }) => {
  const r = await signInAndAsk(page, "alice");
  expect(r.text).toMatch(/denied/i);
  expect(r.text).toContain("R1/R6");
  await expect(page.getByTestId("key-ready")).toHaveCount(0);
  await page.screenshot({ path: join(out, "alice-denied.png"), fullPage: true });
  record("alice", { ...r, decision: "denied", rule: "R1/R6", grant_id: null });
});
