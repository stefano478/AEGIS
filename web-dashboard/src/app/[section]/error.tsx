"use client";

import { Button } from "@/components/ui/button";

export default function SectionError({ reset }: { reset: () => void }) {
  return (
    <div className="work-stack" role="alert">
      <p className="work-error">Impossibile visualizzare la sezione.</p>
      <Button className="w-fit" variant="outline" onClick={reset}>Riprova</Button>
    </div>
  );
}
