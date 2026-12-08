// Built-in LLM client for manual promotion-proposal generation.
//
// Zero external dependencies (standard fetch only). Supports Gemini, Anthropic,
// and OpenAI so self-hosters can attach whichever API key they already hold,
// while leaving normal ctxbase operation 100% functional without any LLM key.

import {
  buildPromotionPrompt,
  parseProposalOutput,
  type Entry,
  type GeneratedProposalDraft,
} from "../core/index.js";

export interface ProposalGenerator {
  readonly provider: string;
  generate(input: {
    section: string;
    header: string;
    entries: Entry[];
  }): Promise<GeneratedProposalDraft>;
}

export interface PromotionLlmEnv {
  PROMOTION_PROVIDER?: string;
  PROMOTION_MODEL?: string;
  GEMINI_API_KEY?: string;
  GEMINI_MODEL?: string;
  OPENAI_API_KEY?: string;
  OPENAI_MODEL?: string;
  OPENAI_BASE_URL?: string;
  ANTHROPIC_API_KEY?: string;
  ANTHROPIC_MODEL?: string;
}

const DEFAULT_GEMINI_MODELS = ["gemini-3.8-flash", "gemini-3.5-flash-lite", "gemini-2.5-flash"];
const DEFAULT_OPENAI_MODEL = "gpt-4.1-mini";
const DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-5";

export class GeminiProposalGenerator implements ProposalGenerator {
  readonly provider = "gemini";

  constructor(
    private readonly apiKey: string,
    private readonly models: string[] = DEFAULT_GEMINI_MODELS,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  async generate(input: {
    section: string;
    header: string;
    entries: Entry[];
  }): Promise<GeneratedProposalDraft> {
    const prompt = buildPromotionPrompt(input.section, input.header, input.entries);
    let lastError = "";
    for (const model of this.models) {
      const res = await this.fetchImpl(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-goog-api-key": this.apiKey,
          },
          body: JSON.stringify({
            contents: [{ role: "user", parts: [{ text: prompt }] }],
            generationConfig: { responseMimeType: "application/json" },
          }),
        },
      );
      if (res.status === 429 || res.status === 404) {
        lastError = `${model}: ${res.status}`;
        continue;
      }
      if (!res.ok) {
        throw new Error(`Gemini API error (${model}): HTTP ${res.status} ${(await res.text()).slice(0, 300)}`);
      }
      const data = (await res.json()) as {
        candidates?: { content?: { parts?: { text?: string }[] } }[];
      };
      const raw = data.candidates?.[0]?.content?.parts?.map((p) => p.text ?? "").join("") ?? "";
      return parseProposalOutput(raw, `gemini:${model}`);
    }
    throw new Error(`Gemini API: 利用可能なモデルがありませんでした（${lastError}）`);
  }
}

export class OpenAiProposalGenerator implements ProposalGenerator {
  readonly provider = "openai";

  constructor(
    private readonly apiKey: string,
    private readonly model: string = DEFAULT_OPENAI_MODEL,
    private readonly baseUrl: string = "https://api.openai.com/v1",
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  async generate(input: {
    section: string;
    header: string;
    entries: Entry[];
  }): Promise<GeneratedProposalDraft> {
    const prompt = buildPromotionPrompt(input.section, input.header, input.entries);
    const url = `${this.baseUrl.replace(/\/+$/, "")}/chat/completions`;
    const res = await this.fetchImpl(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${this.apiKey}`,
      },
      body: JSON.stringify({
        model: this.model,
        response_format: { type: "json_object" },
        messages: [{ role: "user", content: prompt }],
      }),
    });
    if (!res.ok) {
      throw new Error(`OpenAI API error (${this.model}): HTTP ${res.status} ${(await res.text()).slice(0, 300)}`);
    }
    const data = (await res.json()) as {
      choices?: { message?: { content?: string } }[];
    };
    const raw = data.choices?.[0]?.message?.content ?? "";
    return parseProposalOutput(raw, `openai:${this.model}`);
  }
}

export class AnthropicProposalGenerator implements ProposalGenerator {
  readonly provider = "anthropic";

  constructor(
    private readonly apiKey: string,
    private readonly model: string = DEFAULT_ANTHROPIC_MODEL,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  async generate(input: {
    section: string;
    header: string;
    entries: Entry[];
  }): Promise<GeneratedProposalDraft> {
    const prompt = buildPromotionPrompt(input.section, input.header, input.entries);
    const res = await this.fetchImpl("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": this.apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model: this.model,
        max_tokens: 8192,
        messages: [{ role: "user", content: prompt }],
      }),
    });
    if (!res.ok) {
      throw new Error(
        `Anthropic API error (${this.model}): HTTP ${res.status} ${(await res.text()).slice(0, 300)}`,
      );
    }
    const data = (await res.json()) as {
      content?: { type?: string; text?: string }[];
    };
    const raw = (data.content ?? [])
      .filter((b) => b.type === "text")
      .map((b) => b.text ?? "")
      .join("");
    return parseProposalOutput(raw, `anthropic:${this.model}`);
  }
}

/**
 * Pick an LLM generator from Worker env secrets/vars, or null when none is
 * configured. Priority when PROMOTION_PROVIDER is unset: gemini -> anthropic -> openai.
 */
export function resolveProposalGenerator(
  env: PromotionLlmEnv,
  fetchImpl: typeof fetch = fetch,
): ProposalGenerator | null {
  const explicit = env.PROMOTION_PROVIDER?.trim().toLowerCase();
  const buildGemini = () => {
    if (!env.GEMINI_API_KEY) return null;
    const custom = env.PROMOTION_MODEL?.trim() || env.GEMINI_MODEL?.trim();
    const models = custom
      ? [custom, ...DEFAULT_GEMINI_MODELS.filter((m) => m !== custom)]
      : DEFAULT_GEMINI_MODELS;
    return new GeminiProposalGenerator(env.GEMINI_API_KEY, models, fetchImpl);
  };
  const buildAnthropic = () => {
    if (!env.ANTHROPIC_API_KEY) return null;
    const model = env.PROMOTION_MODEL?.trim() || env.ANTHROPIC_MODEL?.trim() || DEFAULT_ANTHROPIC_MODEL;
    return new AnthropicProposalGenerator(env.ANTHROPIC_API_KEY, model, fetchImpl);
  };
  const buildOpenAi = () => {
    if (!env.OPENAI_API_KEY) return null;
    const model = env.PROMOTION_MODEL?.trim() || env.OPENAI_MODEL?.trim() || DEFAULT_OPENAI_MODEL;
    const baseUrl = env.OPENAI_BASE_URL?.trim() || "https://api.openai.com/v1";
    return new OpenAiProposalGenerator(env.OPENAI_API_KEY, model, baseUrl, fetchImpl);
  };

  if (explicit === "gemini") return buildGemini();
  if (explicit === "anthropic") return buildAnthropic();
  if (explicit === "openai") return buildOpenAi();
  return buildGemini() ?? buildAnthropic() ?? buildOpenAi();
}
