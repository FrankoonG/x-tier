import { Button, Card, InlineMessage, Mark } from '@stratum/ui';
import { httpsPanelURL } from './secureTransport.ts';
import { useT } from '../i18n';
import './login.css';

export function SecureConnectionRequired() {
  const { t } = useT();
  return (
    <main className="xtier-login">
      <div className="xtier-login__column">
        <div className="xtier-login__brand"><Mark size={26} /><span className="xtier-login__wordmark">X-Tier</span></div>
        <Card padding="lg">
          <Card.Body className="xtier-login__body">
            <h1 className="xtier-login__title">{t('auth.secure.title')}</h1>
            <InlineMessage variant="warning">{t('auth.secure.body')}</InlineMessage>
            <Button variant="primary" onClick={() => window.location.assign(httpsPanelURL())}>{t('auth.secure.open')}</Button>
          </Card.Body>
        </Card>
      </div>
    </main>
  );
}
