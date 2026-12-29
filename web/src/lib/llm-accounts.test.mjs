import assert from "node:assert/strict";
import { register } from "node:module";
import test from "node:test";

// llm-accounts.ts translates its labels through "@/i18n", which needs the browser and the
// bundler. Replace it with plain {placeholder} filling so this runs under `node --test`.
register(
  `data:text/javascript,${encodeURIComponent(`
    export async function resolve(specifier, context, next) {
      if (specifier === "@/i18n") {
        const src = "export const t = (s, v = {}) => s.replace(/\\\\{(\\\\w+)\\\\}/g, (_, k) => String(v[k]));";
        return { url: "data:text/javascript," + encodeURIComponent(src), shortCircuit: true };
      }
      return next(specifier, context);
    }
  `)}`,
);

const { combinedHealth, groupProfiles, nextAccountName } = await import("./llm-accounts.ts");

const profile = (id, extra = {}) => ({
  id: String(id),
  name: `p${id}`,
  format: "anthropic",
  model: "m",
  api_key_hint: "…abcd",
  rate_per_second: 0,
  rate_per_minute: 0,
  is_default: false,
  priority: 0,
  ...extra,
});
const member = (id, state, extra = {}) => [String(id), { profile_id: String(id), state, fails: 1, cooldown_secs: 30, ...extra }];

test("profiles without a group stay ungrouped, in the order the page always used", () => {
  const { backends, ungrouped } = groupProfiles([
    profile(1, { priority: 5 }),
    profile(2, { account_group: "" }),
    profile(3, { is_default: true, priority: 9 }),
    profile(4, { account_group: "   " }),
  ]);
  assert.deepEqual(backends, []);
  assert.deepEqual(ungrouped.map((p) => p.id), ["3", "2", "4", "1"]);
});

test("profiles sharing a group become one backend, the active one first", () => {
  const { backends, ungrouped } = groupProfiles([
    profile(1, { account_group: "Gemini" }),
    profile(2, { account_group: "Claude" }),
    profile(3),
    profile(4, { account_group: "Claude", is_default: true }),
  ]);
  assert.deepEqual(
    backends.map((b) => [b.group, b.accounts.map((p) => p.id)]),
    [["Claude", ["4", "2"]], ["Gemini", ["1"]]],
  );
  assert.deepEqual(ungrouped.map((p) => p.id), ["3"]);
});

test("combined health counts the accounts that can take a call and names the others", () => {
  const accounts = [profile(1), profile(2), profile(3, { api_key_hint: "" })];
  const ok = combinedHealth(accounts.slice(0, 2), new Map());
  assert.equal(ok.label, "2/2 ready");
  assert.equal(ok.hint, undefined);
  assert.match(ok.cls, /emerald/);

  const some = combinedHealth(accounts, new Map([member(1, "tripped")]));
  assert.equal(some.label, "1/3 ready");
  assert.match(some.cls, /amber/);
  assert.equal(some.hint, "p1: Tripped · 30s\np3: No Key configured");

  // Degraded still takes calls, but the backend is no longer all green.
  const degraded = combinedHealth(accounts.slice(0, 2), new Map([member(1, "degraded")]));
  assert.equal(degraded.label, "2/2 ready");
  assert.match(degraded.cls, /amber/);

  const none = combinedHealth([accounts[0]], new Map([member(1, "tripped")]));
  assert.equal(none.label, "0/1 ready");
  assert.match(none.cls, /destructive/);
});

test("the next account name is free and does not stack suffixes", () => {
  assert.equal(nextAccountName("Claude", ["Claude"]), "Claude #2");
  assert.equal(nextAccountName("Claude #2", ["Claude", "Claude #2"]), "Claude #3");
  assert.equal(nextAccountName("GPT 4", ["GPT 4"]), "GPT 4 #2");
});
