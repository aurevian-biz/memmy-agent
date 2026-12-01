/**
 * L2 bucket signature — "topic + action" (AURE-897).
 *
 * The L1 capture signature (`tag|tag|tool|errCode`) is a *tool triple plus an
 * incidental environment-variable name*. It fragments one recurring lesson
 * across dozens of buckets: a cloud-Mac logout turn records
 * `run|_|run_code|EXIT_1` one day and `git|run|run_code|FETCH_HEAD` the next,
 * so no bucket ever reaches `minEpisodesForActivation`.
 *
 * This module derives the *candidate pool* dimension instead:
 *
 *   topic:<domain>|action:<verb>
 *
 * - `topic` is projected from the turn's session context (resource / issue
 *   family / repo / external service). Concrete paths, command hashes and
 *   environment variable names are deliberately excluded: they are what made
 *   the old signature unstable.
 * - `action` is the single intentional act the tool-call sequence performs.
 *   The vocabulary is deliberately coarse (four verbs) — coarse enough that a
 *   repeating lesson can collect three or more episodes, fine enough to keep
 *   "dial" and "logout" apart.
 *
 * The legacy capture signature is kept alongside the new key (`legacyKey`) for
 * one version cycle; the pool row carries it in its evidence JSON, so both
 * dimensions stay measurable without a schema change and without recomputing
 * history.
 *
 * The derivation is pure and deterministic: same trace in, same key out. No
 * LLM call is added on the write path and no threshold is touched.
 */

export interface L2SignatureToolCall {
  name?: string;
  input?: unknown;
  output?: unknown;
}

export interface L2SignatureInput {
  /** L1 capture tags (the first three of which the legacy signature used). */
  tags?: string[];
  toolCalls?: ReadonlyArray<L2SignatureToolCall>;
  reflection?: string | null;
  userText?: string;
  agentText?: string;
  summary?: string;
  title?: string;
  /** The stored L1 capture signature (`tag|tag|tool|errCode`). */
  legacySignature?: string;
}

export interface L2BucketSignature {
  /** `topic:<domain>|action:<verb>` — the new `l2_candidate_pool.candidate_key`. */
  key: string;
  topic: string;
  action: string;
  /** The legacy tool-triple signature, kept for one version cycle. */
  legacyKey: string;
}

export const L2_TOPIC_PREFIX = "topic:";
export const L2_ACTION_PREFIX = "action:";

/** Domains are coarse resource families, never paths, hashes or env vars. */
interface VocabularyRule {
  value: string;
  pattern: RegExp;
  weight: number;
}

const TOPIC_RULES: ReadonlyArray<VocabularyRule> = [
  // Highest specificity first: a turn that touches the billed remote desktop is
  // about the remote desktop even when it also edits an issue comment.
  { value: "cloud-mac", weight: 4, pattern: /云\s*mac|云mac|macincloud\.com|macincloud|as227|8\.49\.218\.227|xfreerdp|rdp[-_ ]?driver|远程桌机/i },
  { value: "ci-gate", weight: 2, pattern: /gh workflow|workflow_dispatch|workflow run|\.github\/workflows|ios\.yml|github actions|runner\b/i },
  { value: "llm-runtime", weight: 2, pattern: /llama\.cpp|llama-server|vllm|ollama|sglang|\bgpu\b|tok\/s/i },
  { value: "git-merge", weight: 1.5, pattern: /merge-tree|git merge(?!-base)|git rebase|cherry-pick|fast-forward|合并提交|n-way merge/i },
  { value: "bookleaf", weight: 1.5, pattern: /bookleaf|bookreader|阅读器|xcodebuild|exportArchive|testflight|app store connect/i },
  { value: "memmy", weight: 1.5, pattern: /memmy|memory\.sqlite|l2_candidate|policy_induction|18960/i },
  { value: "docker", weight: 1.5, pattern: /\bdocker\b|docker compose|dockerfile|container\b/i },
  { value: "multica", weight: 1, pattern: /multica|issue comment|派单|comment add|wakeup|触发线程/i }
];

/**
 * Four intentional acts. `rerun` / `push` / `merge` from the rollout notes fold
 * into `change` on purpose: keeping them apart re-fragments exactly the class of
 * lesson this issue is about (the same cloud-Mac cleanup shows up once as a
 * "rerun" turn and once as a "push" turn).
 */
const ACTION_RULES: ReadonlyArray<VocabularyRule> = [
  { value: "logout", weight: 3, pattern: /登出|log\s*out|logout|\.logout-done|pkill[^\n]*xfreerdp|taskkill[^\n]*xfreerdp|断开会话|停表|关机|注销/i },
  // "登录态" or a login *mention* is not a dial; require the action to name the
  // remote end (or the RDP client invocation itself).
  { value: "dial", weight: 2.5, pattern: /拨号|上机|xfreerdp\s+\/v:|\/v:[^\s]*:6000|rdp 连接|连接云\s*mac|重拨|登[录入][^。\n]{0,12}(云\s*mac|macincloud|rdp|桌面|as227)/i },
  { value: "verify", weight: 2, pattern: /核验|复核|核查|确认是否|是否真正|独立复核|\bverify\b|核对|取证|读取|检查|inspect|consistency check/i },
  { value: "change", weight: 1.6, pattern: /修复|改成|改为|补丁|\bpatch\b|edit|xcodebuild|npm run build|\barchive\b|exportArchive|编译|构建|vitest|playwright|跑测试|git push|gh pr merge|git merge|合并|rerun|重跑|重试|\bretry\b/i }
];

const DEFAULT_TOPIC = "general";
const DEFAULT_ACTION = "verify";
const MAX_MATCHES_PER_FIELD = 3;
const MAX_COMMAND_CHARS = 20_000;
const MAX_PROSE_CHARS = 4_000;

/**
 * Field weights encode evidence quality, not text length:
 * the tool-call command surface is what the turn *did*; the summary/title are
 * the turn's own framing; free prose is weakest; tool *outputs* are excluded
 * because they mostly quote the issue text and files they read.
 */
const FIELD_WEIGHTS = {
  command: 3,
  summary: 2,
  title: 1.5,
  tags: 1.5,
  user: 1,
  agent: 1
} as const;

type SignatureField = keyof typeof FIELD_WEIGHTS;

/**
 * Topic evidence is restricted to what the turn itself was *about*: the command
 * surface, the turn summary/title and the capture tags — the same surface the
 * supervisor's "34 cloud-Mac candidates" query sampled. Free-form user/agent
 * prose is excluded: an agent narrating "上一轮云 Mac 已登出" inside a gate
 * review must not drag that review into the cloud-Mac bucket.
 */
const TOPIC_FIELDS: ReadonlyArray<SignatureField> = ["command", "summary", "title", "tags"];

function clip(text: string, max: number): string {
  return text.length > max ? text.slice(0, max) : text;
}

function fieldTexts(input: L2SignatureInput): Record<SignatureField, string> {
  const calls = input.toolCalls ?? [];
  const command = clip(
    calls.map((call) => stringifyOptional(call.input)).join("\n"),
    MAX_COMMAND_CHARS
  );
  return {
    command,
    summary: clip(input.summary ?? "", MAX_PROSE_CHARS),
    title: clip(input.title ?? "", 400),
    tags: (input.tags ?? []).join(" "),
    user: clip(input.userText ?? "", MAX_PROSE_CHARS),
    agent: clip(input.agentText ?? "", MAX_PROSE_CHARS)
  };
}

function stringifyOptional(value: unknown): string {
  if (value === undefined || value === null) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value);
  } catch {
    return "";
  }
}

function countMatches(text: string, pattern: RegExp): number {
  if (!text) return 0;
  const regex = new RegExp(pattern.source, "gi");
  let count = 0;
  while (regex.exec(text) !== null) {
    count += 1;
    if (count >= MAX_MATCHES_PER_FIELD) break;
    if (regex.lastIndex === 0) break;
  }
  return count;
}

/**
 * Topics are picked by *specificity order*, not by hit count: a turn whose
 * commands are mostly CI plumbing but whose subject is the billed remote
 * desktop must land in `cloud-mac`, never in `ci-gate`. The dictionary is
 * ordered most-specific first, so the first rule that matches anywhere in the
 * trace wins.
 */
function firstMatchingRule(
  rules: ReadonlyArray<VocabularyRule>,
  texts: Record<SignatureField, string>
): string | undefined {
  for (const rule of rules) {
    for (const field of TOPIC_FIELDS) {
      if (countMatches(texts[field], rule.pattern) > 0) return rule.value;
    }
  }
  return undefined;
}

/**
 * Actions are picked by weighted dominance: the intentional act is the one the
 * turn's command surface and framing keep coming back to. Ties keep the earlier
 * (more specific) verb.
 */
function dominantRule(
  rules: ReadonlyArray<VocabularyRule>,
  texts: Record<SignatureField, string>
): string | undefined {
  let bestValue: string | undefined;
  let bestScore = 0;
  for (const rule of rules) {
    let score = 0;
    for (const [field, weight] of Object.entries(FIELD_WEIGHTS) as Array<[SignatureField, number]>) {
      const matches = countMatches(texts[field], rule.pattern);
      if (matches > 0) score += weight * rule.weight * matches;
    }
    if (score > bestScore) {
      bestScore = score;
      bestValue = rule.value;
    }
  }
  return bestValue;
}

/** Derive `topic:<domain>|action:<verb>` for one L1 trace. */
export function l2BucketSignature(input: L2SignatureInput): L2BucketSignature {
  const texts = fieldTexts(input);
  const topic = firstMatchingRule(TOPIC_RULES, texts) ?? DEFAULT_TOPIC;
  const action = dominantRule(ACTION_RULES, texts) ?? DEFAULT_ACTION;
  return {
    key: `${L2_TOPIC_PREFIX}${topic}|${L2_ACTION_PREFIX}${action}`,
    topic,
    action,
    legacyKey: input.legacySignature ?? ""
  };
}

export function isTopicActionSignature(signature: string): boolean {
  return signature.startsWith(L2_TOPIC_PREFIX) && signature.includes(`|${L2_ACTION_PREFIX}`);
}

export function parseTopicActionSignature(
  signature: string
): { topic: string; action: string } | null {
  if (!isTopicActionSignature(signature)) return null;
  const [topicPart, actionPart] = signature.split("|");
  const topic = (topicPart ?? "").slice(L2_TOPIC_PREFIX.length);
  const action = (actionPart ?? "").slice(L2_ACTION_PREFIX.length);
  if (!topic || !action) return null;
  return { topic, action };
}
