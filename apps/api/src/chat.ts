import { tools, toolJsonSchema, runTool, type UniversitasClient } from "@universitas/sdk";

export type ChatRole = "user" | "assistant";
export interface ChatMessage {
  role: ChatRole;
  content: string;
}

export interface LlmConfig {
  provider: "anthropic" | "openai" | "gemini" | "openai-compatible";
  apiKey?: string;
  model: string;
  baseUrl?: string;
}

/** A step the person has to approve in their wallet; the chat never signs or sends anything itself. */
export interface PendingAction {
  tool: string;
  summary: string;
  request: unknown;
}

export interface ChatResult {
  reply: string;
  actions: PendingAction[];
  toolCalls: { name: string; args: unknown }[];
}

interface ToolCall {
  id: string;
  name: string;
  args: Record<string, unknown>;
}

interface Turn {
  text: string;
  toolCalls: ToolCall[];
}

const SYSTEM = (account?: string) =>
  [
    "You are the assistant of an organisation's governance system running on the Universitas blockchain.",
    "Answer from the tools, which read the chain directly; never invent proposals, votes, people or records.",
    "Ids on chain are keccak256 hashes of labels such as 'unit.university'; use resolve_id to get them.",
    "Weights and thresholds are in basis points (10000 = 100%) and voting weights use 18 decimals.",
    "You cannot vote or sign. To vote, call a prepare_* tool; the person then approves the request in their wallet.",
    "Before preparing a vote, say exactly what will be signed and ask the person to confirm.",
    "Reply in the language the person writes in (Ukrainian or English).",
    account ? `The person's account address is ${account}.` : "The person has not connected an account.",
  ].join(" ");

const MAX_STEPS = 8;

/** Provider-agnostic tool loop: the same tools as the MCP server, any of the supported LLMs. */
export async function chat(client: UniversitasClient, llm: LlmConfig, history: ChatMessage[], account?: string): Promise<ChatResult> {
  const adapter = adapters[llm.provider];
  const state = adapter.start(SYSTEM(account), history);
  const actions: PendingAction[] = [];
  const toolCalls: ChatResult["toolCalls"] = [];

  for (let step = 0; step < MAX_STEPS; step++) {
    const turn = await adapter.call(llm, state);
    if (turn.toolCalls.length === 0) return { reply: turn.text, actions, toolCalls };
    const results = [];
    for (const call of turn.toolCalls) {
      toolCalls.push({ name: call.name, args: call.args });
      let output: unknown;
      try {
        output = await runTool(client, call.name, call.args);
        const o = output as { kind?: string; summary?: string };
        if (o && o.kind === "signature_request") actions.push({ tool: call.name, summary: o.summary ?? call.name, request: output });
      } catch (e) {
        output = { error: e instanceof Error ? e.message : String(e) };
      }
      results.push({ call, output });
    }
    adapter.addResults(state, turn, results);
  }
  return { reply: "I stopped after too many steps. Please ask again more specifically.", actions, toolCalls };
}

// ------------------------------------------------------------------ adapters

interface Adapter<S> {
  start(system: string, history: ChatMessage[]): S;
  call(llm: LlmConfig, state: S): Promise<Turn>;
  addResults(state: S, turn: Turn, results: { call: ToolCall; output: unknown }[]): void;
}

async function post(url: string, headers: Record<string, string>, body: unknown) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });
  const json = (await res.json()) as Record<string, unknown>;
  if (!res.ok) throw new Error(`LLM provider error ${res.status}: ${JSON.stringify(json).slice(0, 500)}`);
  return json;
}

const toolList = () => tools.map((t) => ({ name: t.name, description: t.description, schema: toolJsonSchema(t) }));

// Anthropic Messages API
type AnthropicState = { system: string; messages: unknown[] };
const anthropic: Adapter<AnthropicState> = {
  start: (system, history) => ({ system, messages: history.map((m) => ({ role: m.role, content: m.content })) }),
  async call(llm, state) {
    const json = await post(
      `${llm.baseUrl ?? "https://api.anthropic.com"}/v1/messages`,
      { "x-api-key": llm.apiKey ?? "", "anthropic-version": "2023-06-01" },
      {
        model: llm.model,
        max_tokens: 2048,
        system: state.system,
        messages: state.messages,
        tools: toolList().map((t) => ({ name: t.name, description: t.description, input_schema: t.schema })),
      },
    );
    const content = json.content as { type: string; text?: string; id?: string; name?: string; input?: Record<string, unknown> }[];
    state.messages.push({ role: "assistant", content });
    return {
      text: content.filter((c) => c.type === "text").map((c) => c.text).join("\n"),
      toolCalls: content.filter((c) => c.type === "tool_use").map((c) => ({ id: c.id!, name: c.name!, args: c.input ?? {} })),
    };
  },
  addResults(state, _turn, results) {
    state.messages.push({
      role: "user",
      content: results.map((r) => ({ type: "tool_result", tool_use_id: r.call.id, content: JSON.stringify(r.output) })),
    });
  },
};

// OpenAI Chat Completions, also used for OpenAI-compatible internal servers (vLLM, Ollama, LM Studio...)
type OpenAiState = { messages: unknown[] };
const openai: Adapter<OpenAiState> = {
  start: (system, history) => ({ messages: [{ role: "system", content: system }, ...history] }),
  async call(llm, state) {
    const base = llm.baseUrl ?? "https://api.openai.com/v1";
    const json = await post(`${base}/chat/completions`, llm.apiKey ? { authorization: `Bearer ${llm.apiKey}` } : {}, {
      model: llm.model,
      messages: state.messages,
      tools: toolList().map((t) => ({ type: "function", function: { name: t.name, description: t.description, parameters: t.schema } })),
    });
    const message = (json.choices as { message: { content?: string; tool_calls?: { id: string; function: { name: string; arguments: string } }[] } }[])[0].message;
    state.messages.push(message);
    return {
      text: message.content ?? "",
      toolCalls: (message.tool_calls ?? []).map((c) => ({ id: c.id, name: c.function.name, args: JSON.parse(c.function.arguments || "{}") })),
    };
  },
  addResults(state, _turn, results) {
    for (const r of results) state.messages.push({ role: "tool", tool_call_id: r.call.id, content: JSON.stringify(r.output) });
  },
};

/** Gemini accepts a subset of JSON Schema; keep only the keys it understands. */
function geminiSchema(schema: unknown): unknown {
  if (Array.isArray(schema)) return schema.map(geminiSchema);
  if (!schema || typeof schema !== "object") return schema;
  const allowed = new Set(["type", "description", "properties", "required", "items", "enum", "format", "nullable", "anyOf", "minimum", "maximum"]);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(schema as Record<string, unknown>)) {
    if (!allowed.has(k)) continue;
    if (k === "properties") {
      out[k] = Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([pk, pv]) => [pk, geminiSchema(pv)]));
    } else {
      out[k] = geminiSchema(v);
    }
  }
  return out;
}

// Google Gemini generateContent
type GeminiState = { system: string; contents: unknown[] };
const gemini: Adapter<GeminiState> = {
  start: (system, history) => ({
    system,
    contents: history.map((m) => ({ role: m.role === "assistant" ? "model" : "user", parts: [{ text: m.content }] })),
  }),
  async call(llm, state) {
    const base = llm.baseUrl ?? "https://generativelanguage.googleapis.com/v1beta";
    const json = await post(`${base}/models/${llm.model}:generateContent`, { "x-goog-api-key": llm.apiKey ?? "" }, {
      systemInstruction: { parts: [{ text: state.system }] },
      contents: state.contents,
      tools: [{ functionDeclarations: toolList().map((t) => ({ name: t.name, description: t.description, parameters: geminiSchema(t.schema) })) }],
    });
    const parts = ((json.candidates as { content: { parts: { text?: string; functionCall?: { name: string; args: Record<string, unknown> } }[] } }[])[0]?.content?.parts) ?? [];
    state.contents.push({ role: "model", parts });
    return {
      text: parts.filter((p) => p.text).map((p) => p.text).join("\n"),
      toolCalls: parts.filter((p) => p.functionCall).map((p, i) => ({ id: String(i), name: p.functionCall!.name, args: p.functionCall!.args ?? {} })),
    };
  },
  addResults(state, _turn, results) {
    state.contents.push({
      role: "user",
      parts: results.map((r) => ({ functionResponse: { name: r.call.name, response: { result: r.output } } })),
    });
  },
};

const adapters: Record<LlmConfig["provider"], Adapter<any>> = {
  anthropic,
  openai,
  "openai-compatible": openai,
  gemini,
};
