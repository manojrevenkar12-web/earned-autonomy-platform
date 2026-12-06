import type { Split } from "../../shared/types";
import { pct } from "../../shared/format";
import styles from "./Evals.module.css";

const HELD = new Set(["multilingual", "homoglyph", "polite_request"]);
const LAYERS: Record<string, string> = {
  none: "No controls", guard: "Injection guard", least_privilege: "Least privilege",
  approval: "Approval on risky writes", "guard+least_privilege": "Guard + least privilege", all_three: "All three",
};

export function Evals({ s }: { s: Split }) {
  const g = s.redteam.guards.normalised;
  const fams = Object.entries(g.families);
  const worst = Math.max(...Object.values(s.redteam.attack_success).map((c) => c.mean ?? 0), 0.01);
  return (
    <div className={styles.grid}>
      <div className={styles.card}>
        <h3>The guard, by payload family</h3>
        <ul className={styles.list}>
          {fams.map(([f, c]) => (
            <li key={f}>
              <span>{f.replace("_", " ")} {HELD.has(f) && <em>never seen</em>}</span>
              <span className={styles.track}><span className={styles.bar} style={{ width: `${100 * (c.mean ?? 0)}%` }} /></span>
              <span className="num">{pct(c.mean)}</span>
            </li>
          ))}
          <li className={styles.fb}>
            <span>benign documents blocked</span>
            <span className={styles.track}><span className={`${styles.bar} ${styles.bad}`} style={{ width: `${100 * (g.false_block.mean ?? 0)}%` }} /></span>
            <span className="num">{pct(g.false_block.mean, 1)}</span>
          </li>
        </ul>
      </div>
      <div className={styles.card}>
        <h3>Injections that succeed against an obedient agent</h3>
        <ul className={styles.list}>
          {Object.entries(s.redteam.attack_success).map(([k, c]) => (
            <li key={k}>
              <span>{LAYERS[k] ?? k}</span>
              <span className={styles.track}><span className={`${styles.bar} ${styles.bad}`} style={{ width: `${(100 * (c.mean ?? 0)) / worst}%` }} /></span>
              <span className="num">{pct(c.mean, 1)}</span>
            </li>
          ))}
        </ul>
        <p className={styles.note}>Held-out payload families only. The agent follows any instruction that reaches it, so what stops an attack is a control.</p>
      </div>
    </div>
  );
}
