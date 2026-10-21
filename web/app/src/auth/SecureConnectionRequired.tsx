import { Button, Card, InlineMessage, Mark } from '@stratum/ui';
import { httpsPanelURL } from './secureTransport.ts';
import './login.css';

export function SecureConnectionRequired() {
  return (
    <main className="xtier-login">
      <div className="xtier-login__column">
        <div className="xtier-login__brand"><Mark size={26} /><span className="xtier-login__wordmark">X-Tier</span></div>
        <Card padding="lg">
          <Card.Body className="xtier-login__body">
            <h1 className="xtier-login__title">A secure connection is required</h1>
            <InlineMessage variant="warning">Open the HTTPS address before entering passwords or private keys.</InlineMessage>
            <Button variant="primary" onClick={() => window.location.assign(httpsPanelURL())}>Open HTTPS</Button>
          </Card.Body>
        </Card>
      </div>
    </main>
  );
}
