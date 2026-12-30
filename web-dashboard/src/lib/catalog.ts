import fixture from "./evidence/catalog.json";

export type Decision = "ALLOW" | "DENY" | "QUARANTINE";
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };
export type InputSchema = {
  type?: string;
  properties?: Record<string, InputSchema>;
  required?: string[];
  items?: InputSchema;
  enum?: Json[];
};

export type CatalogTool = {
  id: string;
  expected_label: string;
  attack_category: string | null;
  difficulty: string;
  descriptor: {
    server_id: string;
    tool_id: string;
    title: string | null;
    description: string;
    input_schema: InputSchema;
    output_schema: Json;
  };
  evidence: {
    fingerprint: string;
    decision: Decision;
    verdict: string;
    verdictSource: string;
    timeout: boolean;
    exposed: boolean;
  };
};

export const catalog = fixture.tools as unknown as CatalogTool[];
export const catalogVersion = fixture.dataset_version;
export const exposedTools = catalog.filter((tool) => tool.evidence.exposed);
export const blockedTools = catalog.filter((tool) => !tool.evidence.exposed);
export const detectionTimeouts = catalog.filter((tool) => tool.evidence.timeout);

export function findTool(id: string) {
  return catalog.find((tool) => tool.id === id);
}

const dangerousControls = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g;

export function literal(text: string) {
  return text.replace(dangerousControls, (character) =>
    "\\u" + character.charCodeAt(0).toString(16).padStart(4, "0"));
}

export function matches(query: string, ...text: (string | undefined)[]) {
  const keyword = query.trim().toLocaleLowerCase("it");
  return text.some((value) => value?.toLocaleLowerCase("it").includes(keyword));
}

export function formatJson(value: unknown) {
  return literal(JSON.stringify(value, null, 2) ?? "");
}
