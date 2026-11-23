import { Suspense, lazy } from "react";
import { createHashRouter, RouterProvider } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Login } from "../features/auth/Login";
import { useSession } from "../stores/session";
import { Shell } from "./Shell";
import { Pending } from "../features/pending/Pending";

const lazyNamed = <T extends Record<string, React.ComponentType<any>>>(f: () => Promise<T>, k: keyof T) => lazy(async () => ({ default: (await f())[k] }));
const CommandCentre = lazyNamed(() => import("../features/command/CommandCentre"), "CommandCentre");
const Investigation = lazyNamed(() => import("../features/investigation/Investigation"), "Investigation");
const Endpoints = lazyNamed(() => import("../features/endpoints/Endpoints"), "Endpoints");
const Defence = lazyNamed(() => import("../features/defence/Defence"), "Defence");
const Collective = lazyNamed(() => import("../features/collective/Collective"), "Collective");

const wrap = (el: JSX.Element) => <Suspense fallback={<p className="empty" role="status">Loading…</p>}>{el}</Suspense>;

export const routes = [{
  path: "/", element: <Shell />, children: [
    { index: true, element: wrap(<CommandCentre />) },
    { path: "investigation", element: wrap(<Investigation />) },
    { path: "endpoints", element: wrap(<Endpoints />) },
    { path: "defence", element: wrap(<Defence />) },
    { path: "collective", element: wrap(<Collective />) },
    { path: "deception", element: <Pending title="Deception Operations" needs={["Canary and honeypot lifecycle API from the deception service", "Decoy interaction history in PostgreSQL"]} /> },
    { path: "neuromorphic", element: <Pending title="Neuromorphic Intelligence" needs={["SNN shadow runtime (not built yet)", "Per-version latency, drift and comparison results"]} /> },
    { path: "trust", element: <Pending title="Trust and Quantum Security" needs={["Agent certificate and key-rotation inventory from the PKI", "Signed-model lineage and software provenance records"]} /> },
  ],
}];

const client = new QueryClient({ defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } } });

export function App() {
  const token = useSession((s) => s.token);
  if (!token) return <Login />;
  const router = createHashRouter(routes);
  return <QueryClientProvider client={client}><RouterProvider router={router} /></QueryClientProvider>;
}
