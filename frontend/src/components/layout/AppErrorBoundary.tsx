import { Component, type ErrorInfo, type ReactNode } from 'react';

interface Props { children: ReactNode; }
interface State { failed: boolean; }

/**
 * Last line of defence against a rendering defect: without it React unmounts the whole tree and the operator is left
 * with a blank page and no way to tell what happened. Server state is unaffected; reloading reads it again.
 */
export class AppErrorBoundary extends Component<Props, State> {
  state: State = { failed: false };

  static getDerivedStateFromError(): State {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // The console is the only sink the panel has; the message stays out of the page because it may quote data.
    console.error('Privacy Guard dashboard failed to render.', error, info.componentStack);
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="app-shell">
        <main>
          <section className="card app-failure" role="alert" aria-labelledby="app-failure-title">
            <p className="eyebrow">Privacy Guard</p>
            <h1 id="app-failure-title">The dashboard stopped unexpectedly</h1>
            <p>Nothing was authorized, executed or verified by this failure. Incidents, decisions and audit records are kept on the server; reload the page to read them again.</p>
            <button type="button" className="button button-primary" onClick={() => window.location.reload()}>Reload the dashboard</button>
          </section>
        </main>
      </div>
    );
  }
}
