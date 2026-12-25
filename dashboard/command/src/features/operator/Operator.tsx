import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago } from "../../lib/format";
import { Empty, Panel, QueryState, Stat, Strip, Tag } from "../../components/ui";
import { ErasureApprovals } from "./ErasureApprovals";
import { roundState } from "../../lib/rounds";

interface Customer { customer_id: string; name: string; alert_count_24h: number; critical_alerts: number }
interface Tenants { total_customers: number; customers: Customer[] }
interface Recovery { recovery_id: string; tenant_id: string; resource: string; state: string; started_at: string }
interface Healing {
  recoveries: Recovery[]; awaiting_approval: Recovery[];
  breakers: { capsule_id: string; state: string }[]; capsules: { capsule_id: string; revoked: boolean }[];
}
interface Fl {
  clients: unknown[]; refusals: unknown[];
  models: { model_version: number }[]; rounds: { round_id: number; state: string; opened_at: string; updates?: number }[];
}

const opts = { staleTime: 30_000, refetchInterval: 30_000 };

export function Operator() {
  const tenants = useQuery({ queryKey: ["op-tenants"], queryFn: () => api<Tenants>("/api/msp/customers"), ...opts });
  const healing = useQuery({ queryKey: ["op-healing"], queryFn: () => api<Healing>("/api/v2/healing/overview"), ...opts });
  const fl = useQuery({ queryKey: ["op-fl"], queryFn: () => api<Fl>("/api/v2/fl/overview"), ...opts });
  const h = healing.data, f = fl.data;
  const waiting = h?.awaiting_approval.length ?? 0;
  const open = h?.breakers.filter((b) => b.state === "open").length ?? 0;
  const latest = f?.rounds[0];
  return (
    <div className="grid">
      <Strip>
        <Stat label="active tenants" value={String(tenants.data?.total_customers ?? 0)} />
        <Stat label="critical alerts (24h)" value={String(tenants.data?.customers.reduce((n, c) => n + c.critical_alerts, 0) ?? 0)} tone={tenants.data?.customers.some((c) => c.critical_alerts > 0) ? "bad" : ""} />
        <Stat label="repairs awaiting approval" value={String(waiting)} tone={waiting ? "warn" : ""} />
        <Stat label="breakers open" value={String(open)} tone={open ? "bad" : ""} />
      </Strip>
      <Panel wide title="Tenants" aside={<span className="muted">{tenants.data ? `${tenants.data.total_customers} active` : ""}</span>}>
        <QueryState q={tenants}>
          {tenants.data?.customers.length ? <div className="tablewrap"><table className="data"><thead><tr><th>Tenant</th><th>Name</th><th className="num">Alerts (24h)</th><th className="num">Critical</th></tr></thead>
            <tbody>{tenants.data.customers.map((c) => (
              <tr key={c.customer_id}><td><strong>{c.customer_id}</strong></td><td className="muted">{c.name}</td><td className="num">{c.alert_count_24h}</td>
                <td className="num">{c.critical_alerts > 0 ? <Tag tone="bad">{c.critical_alerts} critical</Tag> : <span className="muted">0</span>}</td></tr>
            ))}</tbody></table></div> : <Empty>No active tenants.</Empty>}
        </QueryState>
        <p className="muted note">Operator accounts manage tenants and platform services. Customer telemetry, alerts and endpoints are visible only to that customer's own users.</p>
      </Panel>
      <Panel title="Autonomous defence">
        <QueryState q={healing}>
          <div className="stats">
            <Stat label="recoveries" value={String(h?.recoveries.length ?? 0)} />
            <Stat label="awaiting approval" value={String(waiting)} tone={waiting ? "warn" : ""} />
            <Stat label="capsules" value={String(h?.capsules.length ?? 0)} />
            <Stat label="breakers open" value={String(open)} tone={open ? "bad" : ""} />
          </div>
          {waiting > 0 && <ul className="list">{h!.awaiting_approval.map((r) => (
            <li key={r.recovery_id}><Tag tone="warn">approval</Tag> <strong>{r.resource}</strong> <span className="muted">tenant {r.tenant_id} · {ago(r.started_at)}</span></li>
          ))}</ul>}
        </QueryState>
      </Panel>
      <Panel title="Collective intelligence">
        <QueryState q={fl}>
          <div className="stats">
            <Stat label="participants" value={String(f?.clients.length ?? 0)} />
            <Stat label="model versions" value={String(f?.models.length ?? 0)} />
            <Stat label="latest round" value={latest ? `#${latest.round_id} ${roundState(latest).label}` : "–"} />
            <Stat label="refused updates" value={String(f?.refusals.length ?? 0)} tone={f?.refusals.length ? "warn" : ""} />
          </div>
        </QueryState>
      </Panel>
      <ErasureApprovals customers={tenants.data?.customers.map((c) => c.customer_id) ?? []} />
    </div>
  );
}
