"use client";

import { Pie, PieChart } from "recharts";
import { percent } from "@/lib/benchmark-report";

export function DecisionChart({ total, allow, deny }: { total: number; allow: number; deny: number }) {
  const segments = [
    { name: "ALLOW", value: allow, fill: "var(--allow)" },
    { name: "DENY", value: deny, fill: "var(--deny)" },
  ];

  return (
    <div className="decision-chart">
      <div className="decision-ring" aria-hidden="true">
        <PieChart width={178} height={178} accessibilityLayer={false}>
          <Pie data={segments} dataKey="value" cx="50%" cy="50%" innerRadius={66} outerRadius={83}
            paddingAngle={5} cornerRadius={4} startAngle={90} endAngle={-270}
            stroke="none" isAnimationActive={false} rootTabIndex={-1} />
        </PieChart>
        <div className="ring-caption"><strong>{total}</strong><span>tool totali</span></div>
      </div>
      <dl className="decision-legend">
        {segments.map(({ name, value, fill }) => (
          <div key={name}>
            <dt><span className="legend-dot" style={{ backgroundColor: fill }} />{name}</dt>
            <dd>{value}<span>{percent(value / total)}</span></dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
