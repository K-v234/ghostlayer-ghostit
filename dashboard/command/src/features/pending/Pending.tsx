import { Panel } from "../../components/ui";

export function Pending({ title, needs }: { title: string; needs: string[] }) {
  return (
    <Panel wide title={title}>
      <p>This workspace is not connected to a backend yet, so it shows no data rather than invented data.</p>
      <p className="muted">What it needs:</p>
      <ul>{needs.map((n) => <li key={n}>{n}</li>)}</ul>
    </Panel>
  );
}
