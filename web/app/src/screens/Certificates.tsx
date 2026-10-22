import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  Badge, Button, Card, CardBody, CardHeader, Code, Combobox, DataTable, Dialog, Drawer, EmptyState, FacetMenu,
  Field, FormActions, IconMore, IconPlus, InlineMessage, Input, Menu,
  MenuItem, NumberInput, PageHeader, Row, Screen, SearchInput, SegmentedControl, Tag, TagInput, Textarea, toast,
} from '@stratum/ui';
import type { DataTableColumn } from '@stratum/ui';
import {
  CertificateFailure, changeCertificate, getCertificates,
  type CertificateInfo, type CertificateInventory, type CertificateOperation,
} from '../api/certificates.ts';
import { isHTTPS } from '../auth/secureTransport.ts';
import { SecureConnectionRequired } from '../auth/SecureConnectionRequired.tsx';
import { useT } from '../i18n';
import { useControl } from '../state/store';
import { useTablePrefs } from '../state/useTablePrefs';

type Review = {
  title: string;
  description: string;
  revision: number;
  action: CertificateOperation['action'];
  phase: 'checking' | 'ready' | 'applying' | 'refused' | 'unknown';
  message?: string;
};

const MAX_PEM_FILE = 128 * 1024;

type Facet = 'inUse' | 'unused' | 'trust' | 'expired';
const expired = (cert: CertificateInfo) => Date.parse(cert.not_after) <= Date.now();
const FACETS: Record<Facet, (cert: CertificateInfo) => boolean> = {
  inUse: (cert) => cert.in_use_by.length > 0,
  unused: (cert) => !cert.in_use_by.length && cert.has_private_key,
  trust: (cert) => !cert.in_use_by.length && !cert.has_private_key,
  expired,
};

export function Certificates() {
  const { t } = useT();
  const { epoch } = useControl();
  // Read through a ref so `reload` stays stable: its effect's cleanup wipes the
  // draft, and a language switch must not do that.
  const translate = useRef(t);
  translate.current = t;
  const [inventory, setInventory] = useState<CertificateInventory | null>(null);
  const [loading, setLoading] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [panelID, setPanelID] = useState('');
  const [editing, setEditing] = useState<'generate' | 'import' | null>(null);
  const [id, setID] = useState('');
  const [name, setName] = useState('');
  const [domains, setDomains] = useState<string[]>([]);
  const [domainInput, setDomainInput] = useState('');
  const [days, setDays] = useState<number | null>(365);
  const [certificatePEM, setCertificatePEM] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [filesLoading, setFilesLoading] = useState(false);
  const [review, setReview] = useState<Review | null>(null);
  const privateKey = useRef('');
  const keyInput = useRef<HTMLTextAreaElement | null>(null);
  const operation = useRef<CertificateOperation | null>(null);
  const request = useRef<AbortController | null>(null);
  const readTicket = useRef(0);
  const reviewTicket = useRef(0);
  const draftTicket = useRef(0);
  const live = useRef(true);
  const fileReads = useRef(0);
  const applying = useRef(false);
  const [query, setQuery] = useState('');
  const [facets, setFacets] = useState<Set<Facet>>(new Set());
  const prefs = useTablePrefs('certificates');

  const reload = useCallback(async () => {
    if (!isHTTPS()) return;
    const ticket = ++readTicket.current;
    setLoading(true);
    setFailure(null);
    try {
      const next = await getCertificates();
      if (!live.current || ticket !== readTicket.current) return;
      setInventory(next);
      setPanelID(next.bindings.panel ?? '');
    } catch (error) {
      if (live.current && ticket === readTicket.current) setFailure(error instanceof CertificateFailure ? error.message : translate.current('certificates.readFailed'));
    } finally {
      if (live.current && ticket === readTicket.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
      request.current?.abort();
      privateKey.current = '';
      operation.current = null;
      ++draftTicket.current;
    };
  }, [reload]);
  // Re-read when the panel re-reads; apart from the lifecycle above, so the draft survives it.
  useEffect(() => { void reload(); }, [reload, epoch]);

  const clearDraft = () => {
    ++draftTicket.current;
    fileReads.current = 0; setFilesLoading(false);
    privateKey.current = '';
    if (keyInput.current) keyInput.current.value = '';
    setEditing(null);
    setID(''); setName(''); setCertificatePEM(''); setDomains([]); setDomainInput('');
    setFormError(null);
  };

  const startDraft = () => {
    clearDraft();
    setDays(365);
    setDomains(inventory?.panel_hosts ?? []);
    setEditing('generate');
  };

  const closeReview = () => {
    if (review?.phase === 'applying') return;
    ++reviewTicket.current;
    request.current?.abort();
    operation.current = null;
    if (review?.phase === 'unknown') clearDraft();
    setReview(null);
  };

  async function beginReview(next: CertificateOperation, title: string, description: string) {
    if (!isHTTPS() || !inventory || loading || failure) return;
    const ticket = ++reviewTicket.current;
    operation.current = next;
    const base: Review = { title, description, action: next.action, revision: inventory.revision, phase: 'checking' };
    setReview(base);
    const controller = new AbortController();
    request.current = controller;
    const timeout = window.setTimeout(() => controller.abort(), 20_000);
    try {
      await changeCertificate(next, base.revision, true, controller.signal);
      if (live.current && ticket === reviewTicket.current) setReview({ ...base, phase: 'ready' });
    } catch (error) {
      if (live.current && ticket === reviewTicket.current) setReview({
        ...base, phase: 'refused',
        message: error instanceof CertificateFailure ? error.message : t('certificates.checkFailed'),
      });
    } finally { window.clearTimeout(timeout); }
  }

  async function applyReview() {
    if (!isHTTPS() || applying.current || !review || review.phase !== 'ready' || !operation.current) return;
    applying.current = true;
    const next = operation.current;
    const base = review;
    const ticket = ++reviewTicket.current;
    setReview({ ...base, phase: 'applying' });
    const controller = new AbortController();
    request.current = controller;
    const timeout = window.setTimeout(() => controller.abort(), 20_000);
    try {
      await changeCertificate(next, base.revision, false, controller.signal);
      if (!live.current || ticket !== reviewTicket.current) return;
      operation.current = null;
      clearDraft();
      setReview(null);
      toast.success(next.action === 'bind' ? t('certificates.toast.bound') : t('certificates.toast.saved'));
      void reload();
    } catch (error) {
      if (!live.current || ticket !== reviewTicket.current) return;
      const unknown = !(error instanceof CertificateFailure) || error.outcome === 'unknown';
      setReview({ ...base, phase: unknown ? 'unknown' : 'refused',
        message: error instanceof CertificateFailure ? error.message : t('certificates.resultUnknown') });
      if (unknown) {
        operation.current = null;
        clearDraft();
        void reload();
      }
    } finally { window.clearTimeout(timeout); applying.current = false; }
  }

  function submitDraft(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isHTTPS() || !editing || filesLoading) return;
    const allDomains = [...new Set([...domains, ...domainInput.split(/[\s,;]+/).filter(Boolean)])];
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(id) || !name.trim() || name.trim().length > 128) {
      setFormError(t('certificates.err.idName'));
      return;
    }
    if (editing === 'generate') {
      if (!allDomains.length || allDomains.length > 32 || days === null || !Number.isInteger(days) || days < 1 || days > 825) {
        setFormError(t('certificates.err.domainsDays'));
        return;
      }
      setDomains(allDomains); setDomainInput('');
      void beginReview({ action: 'generate', id, name: name.trim(), domains: allDomains, valid_days: days },
        t('certificates.generate.title'), t('certificates.generate.description', { name: name.trim(), id, domains: allDomains.join(', ') }));
    } else {
      if (!certificatePEM.trim()) { setFormError(t('certificates.err.pem')); return; }
      void beginReview({ action: 'import', id, name: name.trim(), certificate_pem: certificatePEM,
        ...(privateKey.current ? { private_key_pem: privateKey.current } : {}) },
      t('certificates.import.title'), t(privateKey.current ? 'certificates.import.withKey' : 'certificates.import.trust', { name: name.trim() }));
    }
  }

  async function loadFile(event: ChangeEvent<HTMLInputElement>, secret: boolean) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!isHTTPS() || !file) return;
    if (file.size > MAX_PEM_FILE) { setFormError(t('certificates.err.fileSize')); return; }
    const ticket = draftTicket.current;
    ++fileReads.current; setFilesLoading(true);
    try {
      const text = await file.text();
      if (!live.current || ticket !== draftTicket.current) return;
      if (secret) {
        privateKey.current = text;
        if (keyInput.current) keyInput.current.value = text;
      } else setCertificatePEM(text);
      setFormError(null);
    } catch {
      if (live.current && ticket === draftTicket.current) setFormError(t('certificates.err.fileRead'));
    } finally {
      if (live.current && ticket === draftTicket.current) {
        --fileReads.current; setFilesLoading(fileReads.current > 0);
      }
    }
  }

  function download(cert: CertificateInfo) {
    const url = URL.createObjectURL(new Blob([cert.certificate_pem], { type: 'application/x-pem-file' }));
    const anchor = document.createElement('a');
    anchor.href = url; anchor.download = cert.id.replace(/[^A-Za-z0-9_.-]/g, '_') + '.pem';
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const ready = inventory !== null && !loading && failure === null;
  const columns: DataTableColumn<CertificateInfo>[] = [
    { key: 'name', header: t('certificates.col.name'), value: (cert) => cert.name, hideable: false, cell: (cert) => <div><strong>{cert.name}</strong><div><Code variant="plain">{cert.id}</Code></div></div> },
    { key: 'domains', header: t('certificates.col.domains'), value: (cert) => cert.domains.join(', '), cell: (cert) => <Row gap="var(--stratum-space-2)">{cert.domains.map((domain) => <Tag key={domain} size="sm">{domain}</Tag>)}</Row> },
    { key: 'issuer', header: t('certificates.col.issuer'), value: (cert) => cert.issuer, cell: (cert) => <>{cert.issuer}{cert.self_signed && <div><Badge variant="warning" size="sm">{t('certificates.selfSigned')}</Badge></div>}</> },
    { key: 'expiry', header: t('certificates.col.expires'), width: 150, value: (cert) => Number.isFinite(Date.parse(cert.not_after)) ? Date.parse(cert.not_after) : null, cell: (cert) => {
      const at = Date.parse(cert.not_after);
      return Number.isFinite(at) ? <div>{new Date(at).toLocaleDateString()}{at <= Date.now() && <div><Badge variant="danger" size="sm">{t('certificates.expired')}</Badge></div>}</div> : t('certificates.unknown');
    } },
    { key: 'usage', header: t('certificates.col.usedBy'), value: (cert) => cert.in_use_by.length, cell: (cert) => cert.in_use_by.length ? <div style={{ display: 'grid', gap: 'var(--stratum-space-2)' }}>{cert.in_use_by.map((usage) => (
      <span key={usage}>{usage.startsWith('inbound:') ? <a href="#/inbounds">{t('certificates.usage.inbound', { id: usage.slice(8) })}</a>
        : usage.startsWith('profile:') ? <a href="#/profiles">{t('certificates.usage.profile', { id: usage.slice(8).replace(/:trust$/, '') })}</a>
          : usage.startsWith('last-known-good:') ? t('certificates.usage.recovery') : usage === 'panel' ? t('certificates.panelHttps') : usage}</span>
    ))}</div> : <span style={{ color: 'var(--stratum-text-muted)' }}>{cert.has_private_key ? t('certificates.unused') : t('certificates.trustCert')}</span> },
    { key: 'actions', header: '', headerLabel: t('certificates.col.actions'), width: 60, hideable: false, cell: (cert) => (
      <Menu trigger={<Button variant="ghost" size="sm" iconOnly icon={<IconMore />} aria-label={t('certificates.actionsFor', { name: cert.name })} />}>
        <MenuItem onSelect={() => download(cert)}>{t('certificates.download')}</MenuItem>
        <MenuItem disabled={!ready || cert.in_use_by.length > 0} onSelect={() => void beginReview(
          { action: 'delete', id: cert.id }, t('certificates.deleteNamed', { name: cert.name }), t('certificates.deleteHelp'),
        )}>{t('certificates.delete')}</MenuItem>
      </Menu>
    ) },
  ];

  const certificates = inventory?.certificates ?? null;
  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return (certificates ?? []).filter((cert) => {
      if (facets.size && ![...facets].some((facet) => FACETS[facet](cert))) return false;
      return !search || [cert.name, cert.id, cert.issuer, ...cert.domains].some((value) => value.toLowerCase().includes(search));
    });
  }, [certificates, query, facets]);
  const count = (facet: Facet) => certificates ? certificates.filter(FACETS[facet]).length : null;
  const filtering = facets.size > 0 || query.trim() !== '';
  const toolbar = (
    <>
      <SearchInput size="sm" value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
        placeholder={t('certificates.filterPlaceholder')} aria-label={t('certificates.filter')} />
      <FacetMenu label={t('console.facet.status')} value={[...facets]} onChange={(next) => setFacets(new Set(next))} options={[
        { value: 'inUse', label: t('certificates.inUse'), count: count('inUse') },
        { value: 'unused', label: t('certificates.unused'), count: count('unused') },
        { value: 'trust', label: t('certificates.trustCert'), count: count('trust') },
        { value: 'expired', label: t('certificates.expired'), count: count('expired') },
      ]} />
      {filtering && <Button size="sm" variant="ghost" onClick={() => { setFacets(new Set()); setQuery(''); }}>{t('console.clearFilters')}</Button>}
    </>
  );

  if (!isHTTPS()) return <SecureConnectionRequired />;
  return (
    <Screen header={<PageHeader title={t('nav.certificates')} description={t('certificates.description')}
      meta={inventory ? <Badge size="sm">{inventory.certificates.length === 1 ? t('certificates.count.one') : t('certificates.count.other', { count: inventory.certificates.length })}</Badge> : <Badge variant="unknown" size="sm">{t('certificates.notRead')}</Badge>}
      actions={<Button size="sm" variant="primary" icon={<IconPlus />} disabled={!ready} onClick={startDraft}>{t('certificates.add')}</Button>} />}>
      {failure && <InlineMessage variant="warning">{failure}</InlineMessage>}
      <DataTable data={visible} columns={columns} rowKey={(cert) => cert.id} {...prefs} stackBelow={720} toolbar={toolbar}
        resetPageKey={`${query}|${[...facets].join()}`}
        loading={!inventory && loading} aria-label={t('certificates.caption')}
        emptyState={<EmptyState headingLevel={3}
          title={t(!certificates ? 'certificates.empty.notRead' : certificates.length ? 'certificates.empty.noMatch' : 'certificates.empty.none')}
          description={t(!certificates ? 'certificates.empty.notReadHelp' : certificates.length ? 'certificates.empty.tryOther' : 'certificates.empty.noneHelp')} />} />
      <Card variant="outlined">
        <CardHeader title={t('certificates.panelHttps')} headingLevel={2} />
        <CardBody>
          <Row align="flex-end">
            <Field label={t('certificates.panelCert')} description={t('certificates.mustCover', { hosts: inventory?.panel_hosts.join(', ') || t('certificates.hostsNotRead') })} style={{ flex: 1 }}>
              <Combobox fullWidth aria-label={t('certificates.panelCert')} value={panelID} onChange={(value) => setPanelID(value ?? '')}
                disabled={!ready} options={(inventory?.certificates ?? []).filter((cert) => cert.has_private_key).map((cert) => ({
                  value: cert.id, label: cert.name, description: cert.domains.join(', '),
                }))} placeholder={t('certificates.select')} emptyLabel={t('certificates.selectEmpty')} />
            </Field>
            <Button variant="default" disabled={!ready || !panelID || panelID === inventory?.bindings.panel}
              onClick={() => void beginReview({ action: 'bind', usage: 'panel', certificate_id: panelID },
                t('certificates.bind.title'), t('certificates.bind.description', { name: inventory?.certificates.find((cert) => cert.id === panelID)?.name ?? panelID }))}>{t('certificates.review')}</Button>
          </Row>
        </CardBody>
      </Card>
      <Drawer open={editing !== null && review === null} onOpenChange={(open) => !open && clearDraft()} title={t('certificates.add')} side="right" size="lg"
        footer={<FormActions><Button variant="subtle" onClick={clearDraft}>{t('certificates.cancel')}</Button>
          <Button type="submit" form="certificate-form" variant="primary" disabled={!ready || filesLoading}>{t('certificates.review')}</Button></FormActions>}>
        {editing && <form id="certificate-form" noValidate onSubmit={submitDraft} style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <SegmentedControl label={t('certificates.source')} value={editing} fullWidth items={[{ value: 'generate', children: t('certificates.source.generate') }, { value: 'import', children: t('certificates.source.import') }]}
            onValueChange={(value) => { ++draftTicket.current; fileReads.current = 0; setFilesLoading(false); privateKey.current = ''; if (keyInput.current) keyInput.current.value = ''; setEditing(value as 'generate' | 'import'); setFormError(null); }} />
          <Field label={t('certificates.f.name')} required><Input value={name} onValueChange={setName} maxLength={128} fullWidth placeholder={t('certificates.f.namePlaceholder')} /></Field>
          <Field label={t('certificates.f.id')} required><Input value={id} onValueChange={setID} maxLength={64} fullWidth placeholder="panel-2026" /></Field>
          {editing === 'generate' ? <>
            <Field label={t('certificates.f.domains')} required description={t('certificates.f.domainsHelp')}>
              <TagInput fullWidth value={domains} onChange={setDomains} inputValue={domainInput} onInputValueChange={setDomainInput}
                normalize={(value) => value.trim().toLowerCase()} duplicates="merge" max={32} splitOnWhitespace commitOnBlur placeholder="node.example.com, 10.130.40.32" />
            </Field>
            <Field label={t('certificates.f.validity')} required><NumberInput fullWidth value={days} onValueChange={setDays} min={1} max={825} step={1} suffix={<span>{t('certificates.f.days')}</span>} /></Field>
            <InlineMessage variant="info">{t('certificates.selfSignedHelp')}</InlineMessage>
          </> : <>
            <Field label={t('certificates.f.certPem')} required><Textarea fullWidth monospace minRows={5} value={certificatePEM} onValueChange={setCertificatePEM} autoComplete="off" spellCheck={false} /></Field>
            <Field label={t('certificates.f.certFile')}><Input type="file" accept=".pem,.crt,.cer" onChange={(event) => void loadFile(event, false)} fullWidth /></Field>
            <Field label={t('certificates.f.keyPem')} description={t('certificates.f.keyPemHelp')}>
              <Textarea ref={(element) => { keyInput.current = element; if (element) element.value = privateKey.current; }}
                onValueChange={(value) => { privateKey.current = value; }} fullWidth monospace minRows={4} autoComplete="off" spellCheck={false} />
            </Field>
            <Field label={t('certificates.f.keyFile')}><Input type="file" accept=".pem,.key" onChange={(event) => void loadFile(event, true)} fullWidth /></Field>
          </>}
          {formError && <InlineMessage variant="warning">{formError}</InlineMessage>}
          {filesLoading && <InlineMessage variant="info">{t('certificates.readingFile')}</InlineMessage>}
        </form>}
      </Drawer>
      <Dialog open={review !== null} onOpenChange={(open) => !open && closeReview()} title={review?.title ?? t('certificates.reviewTitle')}
        dismissible={review?.phase !== 'applying'} size="md"
        footer={<FormActions>
          <Button variant="subtle" disabled={review?.phase === 'applying'} onClick={closeReview}>
            {review?.phase === 'unknown' ? t('certificates.close') : editing ? t('certificates.backToEdit') : t('certificates.cancel')}
          </Button>
          {review?.phase === 'refused' && <Button variant="default" onClick={() => { closeReview(); void reload(); }}>{t('certificates.refreshList')}</Button>}
          {(review?.phase === 'ready' || review?.phase === 'applying') && <Button variant={review.action === 'delete' ? 'danger' : 'primary'}
            loading={review.phase === 'applying'} onClick={() => void applyReview()}>{review.action === 'delete' ? t('certificates.delete') : t('certificates.apply')}</Button>}
        </FormActions>}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
          <p style={{ margin: 0 }}>{review?.description}</p>
          {review?.phase === 'checking' && <InlineMessage variant="info">{t('certificates.checking')}</InlineMessage>}
          {review?.phase === 'ready' && <InlineMessage variant="success">{t('certificates.ready')}</InlineMessage>}
          {review?.message && <InlineMessage variant="warning">{review.message}</InlineMessage>}
        </div>
      </Dialog>
    </Screen>
  );
}
