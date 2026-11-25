import { Suspense, lazy } from "react";
import { createHashRouter, Navigate, RouterProvider } from "react-router-dom";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { Login } from "../features/auth/Login";
import { useSession } from "../stores/session";
import { Shell } from "./Shell";
import { Pending } from "../features/pending/Pending";
import { api } from "../lib/api";
import type { Me } from "../lib/types";

const lazyNamed = <T extends Record<string, React.ComponentType<any>>>(f: () => Promise<T>, k: keyof T) => lazy(async () => ({ default: (await f())[k] }));
const CommandCentre = lazyNamed(() => import("../features/command/CommandCentre"), "CommandCentre");
const Investigation = lazyNamed(() => import("../features/investigation/Investigation"), "Investigation");
const Endpoints = lazyNamed(() => import("../features/endpoints/Endpoints"), "Endpoints");
const Defence = lazyNamed(() => import("../features/defence/Defence"), "Defence");
const Trust = lazyNamed(() => import("../features/trust/Trust"), "Trust");
const Collective = lazyNamed(() => import("../features/collective/Collective"), "Collective");
const Operator = lazyNamed(() => import("../features/operator/Operator"), "Operator");

const wrap = (el: JSX.Element) => <Suspense fallback={<p className="empty" role="status">Loading…</p>}>{el}</Suspense>;

// Platform operators have no customer data: they land on the Operator workspace, tenant users on the Command Centre.
function Home() {
  const me = useQuery({ queryKey: ["me"], queryFn: () => api<Me>("/api/v2/me"), staleTime: 5 * 60_000 });
  if (me.isLoading) return <p className="empty" role="status">Loading…</p>;
  if (me.data?.role === "operator") return <Navigate to="/operator" replace />;
  return wrap(<CommandCentre />);
}

export const routes = [{
  path: "/", element: <Shell />, children: [
    { index: true, element: <Home /> },
    { path: "operator", element: wrap(<Operator />) },
    { path: "investigation", element: wrap(<Investigation />) },
    { path: "endpoints", element: wrap(<Endpoints />) },
    { path: "defence", element: wrap(<Defence />) },
    { path: "collective", element: wrap(<Collective />) },
    { path: "deception", element: <Pending title="Deception Operations" needs={["Canary and honeypot lifecycle API from the deception service", "Decoy interaction history in PostgreSQL"]} /> },
    { path: "neuromorphic", element: <Pending title="Neuromorphic Intelligence" needs={["SNN shadow runtime (not built yet)", "Per-version latency, drift and comparison results"]} /> },
    { path: "trust", element: wrap(<Trust />) },
  ],
}];

const client = new QueryClient({ defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } } });

export function App() {
  const token = useSession((s) => s.token);
  if (!token) return <Login />;
  const router = createHashRouter(routes);
  return <QueryClientProvider client={client}><RouterProvider router={router} /></QueryClientProvider>;
}
