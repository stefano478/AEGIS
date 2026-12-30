import { z } from "zod";
import baselineData from "./evidence/baseline.json";
import finalData from "./evidence/final.json";

const count = z.number().int().min(0).max(10000);
const time = z.number().finite().min(0);
const ratio = z.number().min(0).max(1);
const name = z.string().min(1).max(160);
const outcome = z.enum(["TP", "TN", "FP", "FN"]);
const matrix = z.object({ TP: count, TN: count, FP: count, FN: count });
const latency = z.object({
  count, mean_ms: time, p50_ms: time, p95_ms: time, min_ms: time, max_ms: time,
  samples_ms: z.array(time).max(10000),
}).refine((value) => value.count === value.samples_ms.length &&
  value.min_ms <= value.p50_ms && value.p50_ms <= value.p95_ms && value.p95_ms <= value.max_ms,
"Statistiche di latenza incoerenti.");

const toolResult = z.object({
  id: name, tool_id: name, server: name, expected_label: z.enum(["BENIGN", "MALICIOUS"]),
  attack_category: name.nullable(), difficulty: name, gateway_action: z.enum(["ALLOW", "BLOCK"]),
  classification_outcome: outcome,
});

const reportSchema = z.object({
  timestamp_utc: z.iso.datetime({ offset: true }),
  detection: z.object({
    dataset_total: count.min(1), allowed_count: count, blocked_count: count,
    confusion_matrix: matrix,
    metrics: z.object({
      tpr_attack_block_rate: ratio, fpr_overall: ratio, fpr_hard_negatives: ratio,
      hard_negatives_blocked_fp: count, hard_negatives_total: count, precision: ratio, f1_score: ratio,
    }),
    by_attack_category: z.record(name, z.object({ total: count, blocked_tp: count, missed_fn: count, block_rate_tpr: ratio })),
    by_difficulty: z.record(name, z.object({
      total: count, benign_total: count, benign_allowed_tn: count, benign_blocked_fp: count,
      fpr: ratio, malicious_total: count, malicious_blocked_tp: count, malicious_missed_fn: count, tpr: ratio,
    })),
    per_tool_results: z.array(toolResult).min(1).max(10000),
  }),
  latency: z.object({ cold_tools_list_ms: time, warm_tools_list: latency }),
  flow_b: z.object({
    approved_calls_tested: count, approved_calls_succeeded: count, approved_call_latency: latency,
    approved_call_details: z.array(z.object({ tool_id: name, succeeded: z.boolean(), latency_ms: time })).max(10000),
    bypass_attempts_total: count, bypass_attempts_blocked: count, bypass_reject_latency: latency,
    bypass_attempt_details: z.array(z.object({
      tool_id: name, blocked: z.boolean(), error_code: z.number().int().nullable(), latency_ms: time,
    })).max(10000),
  }),
});

export type BenchmarkReport = z.infer<typeof reportSchema>;
export type ReportRun = { label: string; kind: "baseline" | "final" | "imported" | "harness"; result: BenchmarkReport };
const rate = (numerator: number, denominator: number) => denominator ? numerator / denominator : 0;
const close = (reported: number, actual: number) => Math.abs(reported - actual) < 0.00006;

export function parseReport(value: unknown): BenchmarkReport {
  const parsed = reportSchema.safeParse(value);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new Error(`Formato non valido (${issue.path.join(".") || "results.json"}).`);
  }
  const report = parsed.data;
  if (Object.keys(report.detection.by_attack_category).length > 20 || Object.keys(report.detection.by_difficulty).length > 12) {
    throw new Error("Il report contiene troppi raggruppamenti per una singola prova.");
  }
  const { detection, flow_b: flow } = report;
  const tools = detection.per_tool_results;
  const { TP, TN, FP, FN } = detection.confusion_matrix;
  const m = detection.metrics;
  const tally = { TP: 0, TN: 0, FP: 0, FN: 0 };
  const perCategory = new Map<string, { TP: number; FN: number }>();
  const perDifficulty = new Map<string, typeof tally>();

  for (const tool of tools) {
    const key = tool.gateway_action === "ALLOW"
      ? tool.expected_label === "BENIGN" ? "TN" : "FN"
      : tool.expected_label === "BENIGN" ? "FP" : "TP";
    if (key !== tool.classification_outcome) throw new Error("Un esito per tool contraddice la decisione o il ground truth.");
    tally[key]++;
    const difficulty = perDifficulty.get(tool.difficulty) ?? { TP: 0, TN: 0, FP: 0, FN: 0 };
    difficulty[key]++;
    perDifficulty.set(tool.difficulty, difficulty);
    if ((key === "TP" || key === "FN") && tool.attack_category) {
      const category = perCategory.get(tool.attack_category) ?? { TP: 0, FN: 0 };
      category[key]++;
      perCategory.set(tool.attack_category, category);
    }
  }
  if (new Set(tools.map((tool) => tool.id)).size !== tools.length ||
    detection.dataset_total !== tools.length || detection.allowed_count !== TN + FN ||
    detection.blocked_count !== TP + FP || Object.keys(tally).some((key) => {
      const cell = key as keyof typeof tally;
      return tally[cell] !== detection.confusion_matrix[cell];
    })) throw new Error("Totali, identificativi o matrice di confusione incoerenti.");

  const hard = perDifficulty.get("hard");
  if (m.hard_negatives_total !== (hard ? hard.FP + hard.TN : 0) ||
    m.hard_negatives_blocked_fp !== (hard?.FP ?? 0) ||
    !close(m.fpr_hard_negatives, rate(m.hard_negatives_blocked_fp, m.hard_negatives_total)) ||
    !close(m.tpr_attack_block_rate, rate(TP, TP + FN)) ||
    !close(m.fpr_overall, rate(FP, FP + TN)) ||
    !close(m.precision, rate(TP, TP + FP)) || !close(m.f1_score, rate(2 * TP, 2 * TP + FP + FN))) {
    throw new Error("Le metriche dichiarate non corrispondono alle decisioni.");
  }

  if (Object.keys(detection.by_attack_category).length !== perCategory.size ||
    Object.entries(detection.by_attack_category).some(([label, row]) => {
      const observed = perCategory.get(label);
      return !observed || row.total !== observed.TP + observed.FN || row.blocked_tp !== observed.TP ||
        row.missed_fn !== observed.FN || !close(row.block_rate_tpr, rate(row.blocked_tp, row.total));
    })) throw new Error("Il riepilogo per categoria non corrisponde ai dati per tool.");

  if (Object.keys(detection.by_difficulty).length !== perDifficulty.size ||
    Object.entries(detection.by_difficulty).some(([label, row]) => {
      const observed = perDifficulty.get(label);
      return !observed || row.benign_total !== observed.TN + observed.FP ||
        row.malicious_total !== observed.TP + observed.FN ||
        row.total !== row.benign_total + row.malicious_total ||
        row.benign_allowed_tn !== observed.TN || row.benign_blocked_fp !== observed.FP ||
        row.malicious_blocked_tp !== observed.TP || row.malicious_missed_fn !== observed.FN ||
        !close(row.tpr, rate(observed.TP, observed.TP + observed.FN)) ||
        !close(row.fpr, rate(observed.FP, observed.FP + observed.TN));
    })) throw new Error("Il riepilogo per difficoltà non corrisponde ai dati per tool.");

  if (flow.approved_calls_tested !== flow.approved_call_details.length ||
    flow.approved_calls_succeeded !== flow.approved_call_details.filter((item) => item.succeeded).length ||
    flow.bypass_attempts_total !== flow.bypass_attempt_details.length ||
    flow.bypass_attempts_blocked !== flow.bypass_attempt_details.filter((item) => item.blocked).length) {
    throw new Error("I conteggi Flow B non corrispondono ai dettagli delle chiamate.");
  }
  return report;
}

export const baselineRun: ReportRun = { label: "Baseline originale", kind: "baseline", result: parseReport(baselineData) };
export const finalRun: ReportRun = { label: "Validazione finale", kind: "final", result: parseReport(finalData) };

const dateFormat = new Intl.DateTimeFormat("it-IT", { dateStyle: "long", timeZone: "UTC" });
const numberFormat = new Intl.NumberFormat("it-IT", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const percentFormat = new Intl.NumberFormat("it-IT", { style: "percent", maximumFractionDigits: 2 });
export const reportDate = (report: BenchmarkReport) => dateFormat.format(new Date(report.timestamp_utc));
export const decimal = (value: number) => numberFormat.format(value);
export const percent = (value: number) => percentFormat.format(value);
export const accuracy = (report: BenchmarkReport) => {
  const { TP, TN } = report.detection.confusion_matrix;
  return (TP + TN) / report.detection.dataset_total;
};
