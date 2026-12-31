import { Archive, Fingerprint, Network, ScanSearch } from "lucide-react";

export const components = [
  { name: "Gateway", role: "Mediazione MCP", icon: Network },
  { name: "Detection", role: "Analisi dei tool", icon: ScanSearch },
  { name: "Evaluator", role: "Policy e quarantena", icon: Fingerprint },
  { name: "Audit store", role: "Registro delle decisioni", icon: Archive },
];
