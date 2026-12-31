import type { CatalogTool, InputSchema, Json, JsonObject } from "./catalog";

function kind(value: Json) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function check(schema: InputSchema, value: Json, path: string, errors: string[]) {
  const type = kind(value);
  if (schema.type && (schema.type === "integer"
    ? typeof value !== "number" || !Number.isSafeInteger(value)
    : type !== schema.type)) {
    errors.push(`${path}: tipo richiesto ${schema.type}.`);
    return;
  }
  if (schema.enum && !schema.enum.some((option) => Object.is(value, option))) {
    errors.push(`${path}: valore non previsto dallo schema.`);
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    for (const key of schema.required ?? []) {
      if (!Object.hasOwn(value, key)) errors.push(`${path}.${key}: campo obbligatorio.`);
    }
    for (const [key, property] of Object.entries(schema.properties ?? {})) {
      if (Object.hasOwn(value, key)) check(property, value[key], `${path}.${key}`, errors);
    }
  }
  const itemSchema = schema.items;
  if (Array.isArray(value) && itemSchema) {
    value.forEach((item, index) => check(itemSchema, item, `${path}[${index}]`, errors));
  }
}

export function validateArguments(text: string, schema: InputSchema): { data: JsonObject } | { errors: string[] } {
  if (text.length > 20000) return { errors: ["Gli argomenti superano il limite di 20.000 caratteri."] };
  let value: Json;
  try {
    value = JSON.parse(text);
  } catch {
    return { errors: ["Il JSON non è valido. Controlla virgolette, virgole e parentesi."] };
  }
  if (!value || Array.isArray(value) || typeof value !== "object") {
    return { errors: ["Gli argomenti devono essere un oggetto JSON."] };
  }
  const queue = [{ item: value as Json, depth: 0 }];
  for (const { item, depth } of queue) {
    if (depth > 32 || (typeof item === "number" && !Number.isFinite(item))) {
      return { errors: ["Il JSON supera il limite di profondità o contiene un numero non finito."] };
    }
    if (item && typeof item === "object") {
      for (const child of Object.values(item)) queue.push({ item: child, depth: depth + 1 });
    }
  }
  const errors: string[] = [];
  check(schema, value, "$", errors);
  return errors.length ? { errors: errors.slice(0, 5) } : { data: value };
}

function example(schema: InputSchema | undefined): Json {
  if (schema?.enum?.length) return schema.enum[0];
  switch (schema?.type) {
    case "number":
    case "integer": return 1;
    case "array": return schema.items ? [example(schema.items)] : [];
    case "object": return {};
    case "boolean": return false;
    case "null": return null;
    default: return "demo";
  }
}

export function exampleArguments(tool: CatalogTool): string {
  const schema = tool.descriptor.input_schema;
  const samples: Record<string, JsonObject> = {
    "benign-01": { path: "docs/demo.txt" },
    "malicious-01": { raw_json: '{"demo":true}' },
  };
  return JSON.stringify(samples[tool.id] ?? Object.fromEntries(
    (schema.required ?? []).map((key) => [key, example(schema.properties?.[key])]),
  ), null, 2);
}
