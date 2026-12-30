import { LiveOverview } from "@/components/live/overview";
import { LiveSwitch } from "@/components/live/switch";
import {
  BenchmarkKpis, BenchmarkLink, ComponentStatus, DecisionsPanel,
  LatencyPanel, RecentDecisions, SecurityFlow,
} from "@/components/dashboard-panels";

export default function OverviewPage() {
  return (
    <div className="page-stack">
      <div className="page-heading">
        <div>
          <h1>Panoramica</h1>
          <p>Decisioni di sicurezza, stato dei componenti e prestazioni AEGIS.</p>
        </div>
        <BenchmarkLink />
      </div>
      <LiveSwitch live={<LiveOverview />} demo={<>
      <BenchmarkKpis />
      <div className="dashboard-grid">
        <DecisionsPanel />
        <ComponentStatus />
        <RecentDecisions />
        <LatencyPanel />
      </div>
      <SecurityFlow />
      </>} />
    </div>
  );
}
