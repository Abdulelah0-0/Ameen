import assert from "node:assert/strict";
import test from "node:test";

import {
  DETECTION_RULES,
  SOC_SCENARIOS,
  createPlaybookRun,
  detectEvents,
  getScenarioEvents,
  queryEvents,
  resolvePlaybookApproval,
} from "../app/soc-lab.ts";

const expectedRuleByScenario = {
  "suspicious-script": "AMN-EDR-101",
  "password-spray": "AMN-IAM-201",
  ransomware: "AMN-RAN-301",
  "cloud-token": "AMN-CLD-401",
} as const;

test("each training scenario produces the intended correlated alert", () => {
  assert.equal(SOC_SCENARIOS.length, 4);
  assert.equal(DETECTION_RULES.length, 4);
  for (const scenario of SOC_SCENARIOS) {
    const events = getScenarioEvents(scenario.id);
    const alerts = detectEvents(events);
    assert.ok(events.length >= 4, `${scenario.id} should include enough evidence`);
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].ruleId, expectedRuleByScenario[scenario.id]);
    assert.ok(alerts[0].eventIds.length >= 4);
  }
});

test("the educational SIEM query filters normalized fields and event values", () => {
  const events = getScenarioEvents("suspicious-script");
  assert.equal(queryEvents(events, "source:EDR").every((event) => event.source === "EDR"), true);
  assert.deepEqual(queryEvents(events, "action:encoded_script").map((event) => event.id), ["ps-2"]);
  assert.equal(queryEvents(events, "host.name:FIN-LAP-07 severity:high").length, 3);
  assert.deepEqual(queryEvents(events, "ip:198.51.100.24").map((event) => event.id), ["ps-3"]);
  assert.equal(queryEvents(events, "").length, events.length);
});

test("disabling a detection rule creates a visible coverage gap", () => {
  const events = getScenarioEvents("password-spray");
  const alerts = detectEvents(events, DETECTION_RULES.filter((rule) => rule.id !== "AMN-IAM-201").map((rule) => rule.id));
  assert.equal(alerts.length, 0);
});

test("SOAR runs safe steps automatically and pauses at every high-impact approval", () => {
  const alert = detectEvents(getScenarioEvents("ransomware"))[0];
  const started = createPlaybookRun(alert);
  assert.equal(started.steps.find((step) => step.id === "enrich")?.status, "done");
  assert.equal(started.steps.find((step) => step.id === "preserve")?.status, "done");
  assert.equal(started.steps.find((step) => step.id === "isolate")?.status, "awaiting");
  assert.equal(started.status, "running");

  const afterIsolation = resolvePlaybookApproval(started, true);
  assert.equal(afterIsolation.steps.find((step) => step.id === "isolate")?.status, "done");
  assert.equal(afterIsolation.steps.find((step) => step.id === "revoke")?.status, "awaiting");

  const completed = resolvePlaybookApproval(afterIsolation, true);
  assert.equal(completed.status, "completed");
  assert.equal(completed.steps.every((step) => step.status === "done"), true);
  assert.match(completed.audit.join("\n"), /وافق المحلل/);
});

test("a rejected SOAR action is logged and skipped without hiding the decision", () => {
  const alert = detectEvents(getScenarioEvents("cloud-token"))[0];
  const started = createPlaybookRun(alert);
  const completed = resolvePlaybookApproval(started, false);
  assert.equal(completed.steps.find((step) => step.id === "revoke")?.status, "skipped");
  assert.equal(completed.status, "completed");
  assert.match(completed.audit.join("\n"), /رفض المحلل/);
});
