import { LiveSwitch } from "@/components/live/switch";
import { LiveDiscovery } from "@/components/live/discovery";
import { LiveExecution } from "@/components/live/execution";
import { LiveAudit, LiveQuarantine } from "@/components/live/admin";
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DiscoveryPage } from "@/components/workbench/discovery";
import { ExecutionPage } from "@/components/workbench/execution";
import { QuarantinePage } from "@/components/workbench/quarantine";
import { AuditPage } from "@/components/workbench/audit";
import { BenchmarkPage } from "@/components/workbench/benchmark";
import { ArchitecturePage } from "@/components/workbench/architecture";
import { sections } from "@/lib/sections";

type SectionPageProps = { params: Promise<{ section: string }> };
export const dynamicParams = false;

export function generateStaticParams() {
  return sections.map(({ slug }) => ({ section: slug }));
}

export async function generateMetadata({ params }: SectionPageProps): Promise<Metadata> {
  const { section } = await params;
  return { title: sections.find(({ slug }) => slug === section)?.title };
}

const pages = {
  discovery: DiscoveryPage,
  esecuzione: ExecutionPage,
  quarantena: QuarantinePage,
  audit: AuditPage,
  benchmark: BenchmarkPage,
  architettura: ArchitecturePage,
};

const livePages = {
  discovery: LiveDiscovery,
  esecuzione: LiveExecution,
  quarantena: LiveQuarantine,
  audit: LiveAudit,
  benchmark: null,
  architettura: null,
};

export default async function SectionPage({ params }: SectionPageProps) {
  const { section } = await params;
  const item = sections.find(({ slug }) => slug === section);
  if (!item) notFound();
  const { slug, title, description } = item;
  const Page = pages[slug];
  const LivePage = livePages[slug];

  return (
    <div className="page-stack">
      <div className="page-heading"><div><h1>{title}</h1><p>{description}</p></div></div>
      {LivePage ? <LiveSwitch demo={<Page />} live={<LivePage />} /> : <Page />}
    </div>
  );
}
