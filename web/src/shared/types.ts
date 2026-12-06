export type CI = { mean: number | null; lo: number | null; hi: number | null; n: number };
export type Kind = { succeeded: CI; records: CI; n: CI };
export type Split = {
  split: string;
  seeds: number[];
  designs: Record<string, Record<string, CI>>;
  kinds: Record<string, Record<string, Kind>>;
  paired: Record<string, CI>;
  redteam: {
    guards: Record<string, { dev_catch: CI; heldout_catch: CI; false_block: CI; families: Record<string, CI> }>;
    attack_success: Record<string, CI>;
  };
};
export type Claim = { id: string; owner: string; claim: string; value: number | boolean | null; against: number | boolean | null; passed: boolean };
export type Report = {
  primary: "dev" | "heldout";
  dev: Split;
  heldout: Split | null;
  claims: Claim[];
  names: Record<string, string>;
  what: Record<string, string>;
  kinds: Record<string, string>;
};
