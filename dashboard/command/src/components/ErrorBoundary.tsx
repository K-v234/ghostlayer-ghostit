import { Component, type ReactNode } from "react";

/** A screen that throws (for example on an unexpected API answer) must not blank the whole console: the rail and top bar stay,
 *  the person is told what happened and can retry. Navigating to another workspace resets it. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  componentDidUpdate(prev: { resetKey?: string }) { if (this.state.error && prev.resetKey !== this.props.resetKey) this.setState({ error: null }); }
  componentDidCatch(error: Error) { console.error("workspace crashed:", error); }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <section className="panel crash" role="alert">
        <header className="panel-head"><h2>This workspace could not be shown</h2></header>
        <div className="panel-body">
          <p>Something in the data it received was not what it expected. Nothing was changed. Try again, or open another workspace from the menu.</p>
          <p className="muted mono">{this.state.error.message}</p>
          <button onClick={() => this.setState({ error: null })}>Try again</button>
        </div>
      </section>
    );
  }
}
