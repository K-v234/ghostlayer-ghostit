import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import type { ProvenanceOverview } from "../../lib/types";
import { Empty, Panel, QueryState, Tag } from "../../components/ui";

type Tone = "ok" | "bad" | "warn" | "neutral";
const stateTone = (s: string): Tone => (s === "valid" || s === "active" ? "ok" : s === "revoked" || s === "expired" ? "bad" : "warn");
const algs = (a: string[]) => (a.length ? a.join(" + ") : "unknown");
const size = (n: number) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
const yes = (b: boolean) => (b ? "yes" : "no");

export function Provenance() {
  const q = useQuery({ queryKey: ["provenance"], queryFn: () => api<ProvenanceOverview>("/api/v2/provenance/overview"), staleTime: 60_000 });
  const d = q.data;
  return (
    <Panel title="Certificates, keys and provenance">
      <QueryState q={q}>
        {!d || !d.available ? <Empty>{d?.note ?? "The trust records cannot be read right now."}</Empty> : (
          <>
            <p><strong>Root of trust</strong></p>
            {d.root ? (
              <p>Root key <code>{d.root.key_id}</code> <Tag tone={stateTone(d.root.status)}>{d.root.status}</Tag> <span className="muted">{algs(d.root.algorithms)}</span></p>
            ) : <Empty>The root key record cannot be read.</Empty>}
            {d.policy ? (
              <>
                <p>Signing policy version {d.policy.version}, algorithms {d.policy.allowed_algs.join(", ")}, hybrid signatures {d.policy.require_hybrid ? "required" : "not required"}</p>
                <p className="muted">Signed by root key <code>{d.policy.signed_by}</code> ({d.policy.signature_alg}); signature parts present: Ed25519 {yes(d.policy.signature_parts.ed25519)}, ML-DSA-65 {yes(d.policy.signature_parts.ml_dsa_65)}; digest {d.policy.digest}</p>
                <ul className="list">{d.policy.signers.map((s) => (
                  <li key={s.key_id}>Signer <code>{s.key_id}</code> <Tag tone={stateTone(s.status)}>{s.status}</Tag> <span className="muted">{algs(s.algorithms)}</span></li>
                ))}</ul>
              </>
            ) : <Empty>The signing policy cannot be read.</Empty>}

            <p><strong>Models and their signatures</strong></p>
            {d.models === null ? <Empty>The model directory cannot be read.</Empty> : d.models.length === 0 ? <Empty>No model files found.</Empty> : (
              <ul className="list">{d.models.map((m) => (
                <li key={m.name}><strong>{m.name}</strong> <span className="muted">{size(m.size)} · sha256 {m.sha256} · {m.modified.slice(0, 10)}</span>{" "}
                  <Tag tone={m.signatures.ed25519 ? "ok" : "warn"}>{m.signatures.ed25519 ? "Ed25519 signature present" : "Ed25519 signature missing"}</Tag>{" "}
                  <Tag tone={m.signatures.hybrid ? "ok" : "warn"}>{m.signatures.hybrid ? "hybrid signature present" : "hybrid signature missing"}</Tag>{" "}
                  <Tag tone={m.signatures.trust ? "ok" : "warn"}>{m.signatures.trust ? "trust signature present" : "trust signature missing"}</Tag></li>
              ))}</ul>
            )}

            <p><strong>Command signers</strong></p>
            {d.command ? (
              <>
                <ul className="list">{d.command.signers.map((s) => (
                  <li key={s.signer}><code>{s.signer}</code> <Tag tone={stateTone(s.state)}>{s.state.replace("_", " ")}</Tag> <span className="muted">{algs(s.algorithms)}{s.not_after ? ` · valid until ${s.not_after}` : ""}</span></li>
                ))}</ul>
                <p className="muted">Trust file signature present: {yes(d.command.trust_file_signed)}. Trust anchor present: {yes(d.command.anchor.present)}{d.command.anchor.present ? ` (${algs(d.command.anchor.algorithms)})` : ""}.</p>
              </>
            ) : <Empty>The command trust file cannot be read.</Empty>}

            <p><strong>Federated model releases</strong> <span className="muted">signature length only; hybrid size is judged by length, not verified here</span></p>
            {d.fl_models == null ? <Empty>The federated model records cannot be read.</Empty> : d.fl_models.length === 0 ? <Empty>No federated model has been released.</Empty> : (
              <ul className="list">{d.fl_models.map((m) => (
                <li key={m.version}>Model version {m.version} <span className="muted">signer {m.signer} · params {m.params} · {m.created_at.slice(0, 10)}{m.round_id != null ? ` · round ${m.round_id}` : ""}</span>{" "}
                  <Tag tone={m.hybrid_by_length ? "ok" : "warn"}>{m.hybrid_by_length ? `hybrid-size signature (${m.signature_chars} characters)` : `short signature (${m.signature_chars} characters)`}</Tag></li>
              ))}</ul>
            )}

            <p><strong>Transport</strong> <span className="muted">{d.transport.source}</span></p>
            <ul className="list">{d.transport.items.map((x) => <li key={x}>{x}</li>)}</ul>
            {d.notes.map((n) => <p key={n} className="muted note" role="note">{n}</p>)}
          </>
        )}
      </QueryState>
    </Panel>
  );
}
