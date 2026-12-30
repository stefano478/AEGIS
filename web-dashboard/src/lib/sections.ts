import {
  Activity, Box, ChartNoAxesColumn, Fingerprint, LayoutGrid, Network, Terminal,
} from "lucide-react";

export const sections = [
  { slug: "discovery", title: "Discovery", icon: Box, description: "Inventario dei tool MCP e decisioni di ammissione." },
  { slug: "esecuzione", title: "Esecuzione tool", icon: Terminal, description: "Contesto e decisioni di autorizzazione per le chiamate ai tool." },
  { slug: "quarantena", title: "Quarantena", icon: Fingerprint, description: "Area dedicata alle segnalazioni e alle revisioni dei tool isolati." },
  { slug: "audit", title: "Audit log", icon: Activity, description: "Registro delle decisioni e correlazione degli eventi AEGIS." },
  { slug: "benchmark", title: "Benchmark", icon: ChartNoAxesColumn, description: "Risultati della validazione sintetica di AEGIS." },
  { slug: "architettura", title: "Architettura", icon: Network, description: "Componenti e percorso delle richieste nel sistema AEGIS." },
] as const;

export const overview = { title: "Panoramica", icon: LayoutGrid };
