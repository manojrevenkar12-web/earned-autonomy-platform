import { useState } from "react";
import type { Report } from "../shared/types";
import { useJSON } from "../shared/useJSON";
import { EmptyState, ErrorState, Skeleton } from "../shared/states";
import { num, pct } from "../shared/format";
import { Exposure } from "../features/exposure/Exposure";
import { Designs } from "../features/designs/Designs";
import { Ablations } from "../features/ablations/Ablations";
import { Evals } from "../features/evals/Evals";
import { Claims } from "../features/claims/Claims";
import styles from "./App.module.css";

export function App({ url = "./data/report.json" }: { url?: string }) {
  const [state, retry] = useJSON<Report>(url, (d) => !d.dev);
  return (
    <div className={styles.page}>
      <header className={styles.top}>
        <span className={styles.brand}>earned-autonomy-platform</span>
        <nav aria-label="Sections">
          <a href="#designs">Designs</a><a href="#ablations">What each part buys</a>
          <a href="#evals">Injection evals</a><a href="#claims">Claims</a>
        </nav>
      </header>
      <main>
        {state.status === "loading" && <Skeleton label="Loading the report" />}
        {state.status === "error" && <ErrorState message={state.message} onRetry={retry} />}
        {state.status === "empty" && <EmptyState title="No results yet">Run <code>eap dev</code>, then <code>eap report</code>.</EmptyState>}
        {state.status === "ready" && <Console r={state.data} />}
      </main>
    </div>
  );
}

function Console({ r }: { r: Report }) {
  const [split, setSplit] = useState<"dev" | "heldout">(r.primary);
  const s = (split === "heldout" ? r.heldout : r.dev) ?? r.dev;
  const p = s.paired;
  const contain = (d: string) => s.designs[d].median_contain_hours.mean;
  return (
    <>
      <section className={styles.hero}>
        <div className={styles.heroText}>
          <h1>Every agent gets a name, an owner and a limit.</h1>
          <p className={styles.lede}>
            A simulated 320-person company runs AI agents for a quarter while attackers try injection, stolen tokens and
            account takeover. With per-agent identity, review that reads the identity, and a triage agent whose actions can be
            undone, records exposed fall <b className="num">{pct(-(p.records_exposed_rel_vs_today.mean ?? 0), 0)}</b>, analyst
            hours <span className="num">{pct(-(p.analyst_hours_rel_vs_today.mean ?? 0), 0)}</span>, and containment takes{" "}
            <span className="num">{num(contain("platform"), 1)}</span> hours instead of <span className="num">{num(contain("today"), 1)}</span>.
          </p>
          {r.heldout && (
            <div className={styles.split} role="radiogroup" aria-label="Which seeds">
              {(["heldout", "dev"] as const).map((k) => (
                <button key={k} role="radio" aria-checked={split === k} className={split === k ? styles.on : undefined} onClick={() => setSplit(k)}>
                  {k === "heldout" ? "Held-out seeds, run once" : "Development seeds"}
                </button>
              ))}
            </div>
          )}
        </div>
        <Exposure s={s} kinds={r.kinds} />
      </section>

      <section id="designs" className={styles.section}>
        <h2>Three designs and their ablations, the same quarter</h2>
        <p className={styles.lead}>Every design faces the same attacks, the same changes and the same leavers. Usual automation (HR-driven offboarding, a rules linter, new detections) on its own barely moves exposure.</p>
        <Designs s={s} names={r.names} what={r.what} />
      </section>

      <section id="ablations" className={styles.section}>
        <h2>Take one part away</h2>
        <p className={styles.lead}>Each row is the platform with a single switch changed. Shared keys and human-only triage cost the most; disabling accounts instead of revoking sessions is what locks people out.</p>
        <Ablations s={s} names={r.names} />
      </section>

      <section id="evals" className={styles.section}>
        <h2>Prompt injection, held-out payloads</h2>
        <p className={styles.lead}>The guard is trained on six payload families and tested on three it has never seen. No single layer is enough; with all three, {pct(s.redteam.attack_success.all_three.mean, 1)} of held-out injections succeed.</p>
        <Evals s={s} />
      </section>

      <section id="claims" className={styles.section}>
        <h2>Claims written before the held-out run</h2>
        <Claims claims={r.claims} primary={r.primary} />
      </section>
      <footer className={styles.foot}>Simulated company, not Multiverse data. See the README for the limits.</footer>
    </>
  );
}
