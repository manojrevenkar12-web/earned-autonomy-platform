import type { Split } from "../../shared/types";
import { pct } from "../../shared/format";
import styles from "./Ablations.module.css";

/** Each ablation changes one switch of the platform: what it does to records exposed and to lockout hours. */
export function Ablations({ s, names }: { s: Split; names: Record<string, string> }) {
  const abs = Object.keys(s.designs).filter((k) => k.startsWith("platform_"));
  const rows = abs.map((k) => ({ k, rec: s.paired[`records_${k}_rel`], dis: s.paired[`disruption_${k}_rel`] }))
    .sort((a, b) => (b.rec.mean ?? 0) - (a.rec.mean ?? 0));
  const cap = (v: number) => Math.min(v, 5);
  return (
    <div className={styles.wrap}>
      <div className={styles.head}><span>Switch changed</span><span>Records exposed vs the platform</span><span>Lockout hours vs the platform</span></div>
      <ul className={styles.list}>
        {rows.map(({ k, rec, dis }) => (
          <li key={k}>
            <span className={styles.name}>{cap1(names[k].replace("Platform, ", ""))}</span>
            <Cell v={rec.mean} lo={rec.lo} hi={rec.hi} cap={cap} />
            <Cell v={dis.mean} lo={dis.lo} hi={dis.hi} cap={cap} />
          </li>
        ))}
      </ul>
      <p className={styles.note}>Bars are capped at +500% for space; the number is not.</p>
    </div>
  );
}

function Cell({ v, lo, hi, cap }: { v: number | null; lo: number | null; hi: number | null; cap: (x: number) => number }) {
  const m = v ?? 0;
  const worse = (lo ?? 0) > 0, better = (hi ?? 0) < 0;
  return (
    <span className={styles.cell} title={`${pct(v, 0, true)} (95% interval ${pct(lo, 0, true)} to ${pct(hi, 0, true)})`}>
      <span className={styles.track}>
        <span className={styles.zero} />
        <span className={`${styles.bar} ${worse ? styles.worse : better ? styles.better : styles.flat}`}
              style={m >= 0 ? { left: "20%", width: `${(cap(m) / 5) * 80}%` } : { right: "80%", width: `${Math.min(-m, 1) * 20}%` }} />
      </span>
      <span className="num">{pct(v, 0, true)}</span>
    </span>
  );
}

const cap1 = (t: string) => t.charAt(0).toUpperCase() + t.slice(1);
