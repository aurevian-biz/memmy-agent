import { describe, expect, it } from "vitest";
import {
  isTopicActionSignature,
  l2BucketSignature,
  parseTopicActionSignature
} from "../../src/algorithm/l2-signature.js";

describe("l2 bucket signature (AURE-897)", () => {
  it("buckets a cloud-Mac logout turn as topic:cloud-mac|action:logout", () => {
    const bucket = l2BucketSignature({
      tags: ["run", "_"],
      summary: "核验云 Mac 是否真正退出：检查 xfreerdp 残留并写 .logout-done",
      toolCalls: [
        { name: "run_code", input: { command: "pgrep -af xfreerdp; ls -la ~/m4-evidence-754m/.logout-done" } }
      ],
      legacySignature: "run|_|run_code|ERRINFO_RPC_INITIATED_LOGOFF"
    });

    expect(bucket.key).toBe("topic:cloud-mac|action:logout");
    expect(bucket.topic).toBe("cloud-mac");
    expect(bucket.action).toBe("logout");
    // Legacy capture signature survives the change, unchanged.
    expect(bucket.legacyKey).toBe("run|_|run_code|ERRINFO_RPC_INITIATED_LOGOFF");
  });

  it("collapses the same lesson into one bucket even when commands and env vars differ", () => {
    const first = l2BucketSignature({
      tags: ["git", "run"],
      summary: "云 Mac 01:00 档收尾核对，本机核真退出成立",
      toolCalls: [{ name: "run_code", input: { command: "MULTICA_SLACK_SECRET_KEY=x bash check-logout.sh" } }],
      legacySignature: "git|run|run_code|EXIT_1"
    });
    const second = l2BucketSignature({
      tags: ["run", "_"],
      summary: "云 Mac 13:00 档收尾：登出后 8091 未回收，补 pkill",
      toolCalls: [{ name: "run_code", input: { command: "DECOY_WHEN=now RDP_PORT=6000 ./logout.sh" } }],
      legacySignature: "run|_|run_code|MULTICA_DEBUG"
    });

    expect(first.key).toBe(second.key);
    expect(first.key).toBe("topic:cloud-mac|action:logout");
    // The old dimension kept them apart — that is the bug this replaces.
    expect(first.legacyKey).not.toBe(second.legacyKey);
  });

  it("never promotes an environment variable name into the key", () => {
    const bucket = l2BucketSignature({
      tags: ["git", "http"],
      summary: "读取 issue 详情并回帖",
      toolCalls: [{ name: "run_code", input: { command: "env | grep MULTICA_SLACK_SECRET_KEY" } }]
    });
    expect(bucket.key).not.toMatch(/SECRET|MULTICA_DEBUG|EXIT_\d/);
    expect(bucket.topic).not.toMatch(/^[A-Z0-9_]+$/);
  });

  it("separates dial from logout in the same topic", () => {
    const dial = l2BucketSignature({
      summary: "搭建并验证无头 RDP 通道，用 xfreerdp + Xvfb 登录 MacinCloud AS227:6000",
      toolCalls: [{ name: "run_code", input: { command: "setsid nohup xfreerdp /v:AS227.macincloud.com:6000 &" } }]
    });
    expect(dial.key).toBe("topic:cloud-mac|action:dial");
  });

  it("keeps unrelated domains in their own topics", () => {
    const rerun = l2BucketSignature({
      summary: "两个 macOS runner 的 workflow run 无法启动，重跑 workflow_dispatch",
      toolCalls: [{ name: "run_code", input: { command: "gh workflow run ios.yml && gh run rerun 42443946361" } }]
    });
    expect(rerun.key).toBe("topic:ci-gate|action:change");
  });

  it("is deterministic and falls back without inventing a topic", () => {
    const input = { summary: "hello", toolCalls: [] };
    expect(l2BucketSignature(input).key).toBe(l2BucketSignature(input).key);
    expect(l2BucketSignature(input).key).toBe("topic:general|action:verify");
  });

  it("parses only bucket-shaped signatures", () => {
    expect(isTopicActionSignature("topic:cloud-mac|action:logout")).toBe(true);
    expect(isTopicActionSignature("git|run|run_code|EXIT_1")).toBe(false);
    expect(parseTopicActionSignature("topic:cloud-mac|action:logout")).toEqual({
      topic: "cloud-mac",
      action: "logout"
    });
    expect(parseTopicActionSignature("git|run|run_code|EXIT_1")).toBeNull();
  });
});
