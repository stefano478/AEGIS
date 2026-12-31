import Ajv from "ajv";
import Ajv2020 from "ajv/dist/2020";
import { validateArguments } from "@/lib/argument-validation";
import type { JsonObject } from "@/lib/catalog";
import { LiveError } from "./http";
import { object } from "./mcp";

export function argumentChecks(value: unknown, schema?: JsonObject) {
  let payload: string;
  try { payload = JSON.stringify(value); } catch { throw new LiveError(400, "Argomenti troppo annidati."); }
  const check = validateArguments(payload ?? "", { type: "object" });
  if ("errors" in check) throw new LiveError(400, check.errors.join(" "));
  if (!schema) return check.data;

  const queue: unknown[] = [schema];
  for (let index = 0; index < queue.length; index++) {
    if (index >= 1200) throw new LiveError(422, "Schema MCP oltre il limite strutturale.");
    const unit = queue[index];
    if (!object(unit) && !Array.isArray(unit)) continue;
    if (object(unit) && (unit.$async === true || Object.hasOwn(unit, "pattern") || Object.hasOwn(unit, "patternProperties") ||
      ["$ref", "$dynamicRef", "$recursiveRef"].some((key) => typeof unit[key] === "string" && !String(unit[key]).startsWith("#")))) {
      throw new LiveError(422, "Schema MCP con riferimenti esterni, espressioni regolari o validazione asincrona non supportati.");
    }
    const children = Object.values(unit);
    if (queue.length + children.length > 1200) throw new LiveError(422, "Schema MCP oltre il limite strutturale.");
    queue.push(...children);
  }

  try {
    const Validator = typeof schema.$schema === "string" && schema.$schema.includes("2020-12") ? Ajv2020 : Ajv;
    const validator = new Validator({ strict: false, validateFormats: false, allErrors: false, addUsedSchema: false });
    const valid = validator.compile(schema);
    if (!valid(check.data)) throw new LiveError(422, `Argomenti rifiutati dallo schema: ${validator.errorsText(valid.errors)}.`);
  } catch (error) {
    if (error instanceof LiveError) throw error;
    throw new LiveError(422, "Schema MCP non interpretabile dal validatore locale.");
  }
  return check.data;
}
