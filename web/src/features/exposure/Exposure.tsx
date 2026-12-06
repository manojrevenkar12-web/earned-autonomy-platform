import { motion, useReducedMotion } from "framer-motion";
import type { Split } from "../../shared/types";
import { num } from "../../shared/format";
import styles from "./Exposure.module.css";

/** Records exposed per quarter, by attack, today against the platform. */
export function Exposure({ s, kinds }: { s: Split; kinds: Record<string, string> }) {
  const reduce = useReducedMotion();
  const rows = Object.keys(kinds).map((k) => ({ k, today: s.kinds.today[k].records.mean ?? 0, platform: s.kinds.platform[k].records.mean ?? 0 }));
  const max = Math.max(...rows.map((r) => r.today), 1);
  return (
    <figure className={styles.fig}>
      <ul className={styles.legend}>
        <li><span style={{ background: "var(--today)" }} />Today</li>
        <li><span style={{ background: "var(--platform)" }} />Platform</li>
      </ul>
      <ol className={styles.rows}>
        {rows.map((r, i) => (
          <li key={r.k}>
            <span className={styles.label}>{kinds[r.k]}</span>
            <span className={styles.bars} title={`${kinds[r.k]}: ${num(r.today)} records today, ${num(r.platform)} with the platform`}>
              <motion.span className={styles.bar} style={{ background: "var(--today)" }}
                initial={reduce ? false : { width: 0 }} animate={{ width: `${(100 * r.today) / max}%` }}
                transition={{ duration: 0.6, delay: 0.1 + i * 0.05, ease: [0.2, 0, 0, 1] }} />
              <motion.span className={styles.bar} style={{ background: "var(--platform)" }}
                initial={reduce ? false : { width: 0 }} animate={{ width: `${Math.max((100 * r.platform) / max, r.platform ? 0.6 : 0)}%` }}
                transition={{ duration: 0.6, delay: 0.25 + i * 0.05, ease: [0.2, 0, 0, 1] }} />
            </span>
            <span className={`${styles.v} num`}>{num(r.today)}<br /><b>{num(r.platform)}</b></span>
          </li>
        ))}
      </ol>
      <figcaption className={styles.cap}>Records exposed in a quarter, mean over {s.seeds.length} seeds. Same company, same attacks.</figcaption>
    </figure>
  );
}
