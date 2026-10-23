import { useState } from 'react';
import {
  Badge, Button, ByteSizeInput, Card, CardBody, CardHeader, Code, Disclosure,
  EmptyState, Field, FormActions, IconRefresh, IconSettings, InlineMessage,
  NumberInput, PageHeader, Row, Screen, SegmentedControl, SkeletonText,
  Table, formatBytes, pickByteUnit,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import type { MutationResponse, SettingsResponse, SystemSettings } from '../api/types';
import { getSettings, mutations, type SettingsPatchInput } from '../api/control';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { AccountSettings } from '../auth/AccountSettings';
import { useTarget } from '../state/target';
import { useScreenView, useShows } from '../shell/view';
import { useT, type MessageKey } from '../i18n';
import './settings.css';

type Key = keyof SettingsPatchInput;
interface SettingSpec {
  key: Key;
  label: MessageKey;
  description: MessageKey;
  min: number;
  max: number;
}

// These limits mirror settings.Validate; the server remains authoritative.
const LIMITS: SettingSpec[] = [
  { key: 'max_nested_depth', label: 'settings.limit.depth', description: 'settings.limit.depthHelp', min: 1, max: 10 },
  { key: 'max_response_nodes', label: 'settings.limit.nodes', description: 'settings.limit.nodesHelp', min: 1, max: 65536 },
  { key: 'max_response_bytes', label: 'settings.limit.bytes', description: 'settings.limit.bytesHelp', min: 1, max: 16 * 1024 * 1024 },
  { key: 'max_cache_entries', label: 'settings.limit.cache', description: 'settings.limit.cacheHelp', min: 1, max: 100000 },
  { key: 'max_fetch_fan_out', label: 'settings.limit.fanOut', description: 'settings.limit.fanOutHelp', min: 1, max: 64 },
];
const LOG_LEVELS = ['error', 'warn', 'info', 'debug'];
const KEYS: Key[] = ['log_level', ...LIMITS.map((spec) => spec.key)];
const LABELS = Object.fromEntries([['log_level', 'settings.logLevel'], ...LIMITS.map((spec) => [spec.key, spec.label])]) as Record<Key, MessageKey>;

interface Draft {
  revision: number;
  base: SystemSettings;
  values: Partial<Record<Key, string | number | null>>;
}

const displayValue = (key: Key, value: unknown, notReported: string) =>
  value == null ? notReported
    : key === 'max_response_bytes' && typeof value === 'number' ? formatBytes(value)
      : typeof value === 'number' ? value.toLocaleString() : String(value);

export function Settings() {
  const { t } = useT();
  const show = (key: Key, value: unknown) => displayValue(key, value, t('settings.notReported'));
  const { revision, revisionRead, epoch, refresh } = useControl();
  const remote = useTarget().target !== null;
  const shows = useShows();
  const view = useScreenView();
  const read = useDomainRead<SettingsResponse>('settings', getSettings, [revision, epoch]);
  const mutation = useMutationDialog();
  const [draft, setDraft] = useState<Draft | null>(null);
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const settings = read.data?.settings ?? null;
  const base = draft?.base ?? settings;
  const stale = draft !== null && (!current || draft.revision !== revision);
  const changed = draft
    ? KEYS.filter((key) => key in draft.values && draft.values[key] !== draft.base[key])
    : [];
  const valueFor = (key: Key) => draft && key in draft.values ? draft.values[key] : base?.[key];
  const errorFor = (spec: SettingSpec) => {
    if (!draft || !(spec.key in draft.values)) return undefined;
    const value = draft.values[spec.key];
    if (value == null) return t('settings.err.value');
    if (typeof value !== 'number' || !Number.isSafeInteger(value)) return t('settings.err.whole');
    if (value < spec.min || value > spec.max) {
      return t('settings.err.range', { min: show(spec.key, spec.min), max: show(spec.key, spec.max) });
    }
    return undefined;
  };
  const valid = !LIMITS.some((spec) => errorFor(spec))
    && LOG_LEVELS.includes(String(valueFor('log_level')));

  function edit(key: Key, value: string | number | null) {
    if (!current || !settings || stale) return;
    setDraft((previous) => ({
      revision: previous?.revision ?? revision,
      base: previous?.base ?? settings,
      values: { ...previous?.values, [key]: value },
    }));
  }

  function reviewChanges() {
    if (!draft || !current || stale || !valid || changed.length === 0) return;
    const patch = Object.fromEntries(changed.map((key) => [key, draft.values[key]])) as SettingsPatchInput;
    mutation.open({
      operation: mutations.settingsUpdate(patch),
      expectedRevision: draft.revision,
      title: t('settings.save.title'),
      confirmLabel: t('settings.save.confirm'),
      summarise: (payload) => {
        const proposed = (payload as MutationResponse<{ settings: SystemSettings }> | null)?.result?.settings;
        const columns: TableColumn<Key>[] = [
          { key: 'setting', header: t('settings.col.setting'), cell: (key) => t(LABELS[key]) },
          { key: 'current', header: t('settings.col.current'), cell: (key) => show(key, draft.base[key]) },
          { key: 'proposed', header: t('settings.col.proposed'), cell: (key) => show(key, proposed?.[key]) },
        ];
        return <Table data={changed} columns={columns} rowKey={(key) => key} layout="auto" />;
      },
    });
  }

  return (
    <Screen header={<PageHeader title={t('nav.settings')} description={t('settings.description')} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={!read.failure.blocked
        ? <Button size="sm" icon={<IconRefresh />} onClick={() => void read.reload()}>{t('settings.tryAgain')}</Button>
        : undefined} />}
      {stale && (
        <InlineMessage variant="warning">
          {t('settings.stale')}
        </InlineMessage>
      )}
      {shows('limits') && <Card variant="outlined">
        <CardHeader headingLevel={2} title={t('settings.card')} />
        <CardBody>
          {!settings && read.loading ? <SkeletonText lines={8} /> : !base ? (
            <EmptyState title={t('settings.unavailable')} icon={<IconSettings />} headingLevel={3}
              description={t('settings.unavailableHelp')} />
          ) : (
            <form className="xtier-settings" onSubmit={(event) => { event.preventDefault(); reviewChanges(); }}>
              <Field label={t('settings.logLevel')} group orientation="horizontal" description={t('settings.logLevelHelp')}>
                <SegmentedControl label={t('settings.logLevel')} value={String(valueFor('log_level') ?? '')}
                  onValueChange={(value) => edit('log_level', value)}
                  items={LOG_LEVELS.map((value) => ({ value, children: value }))}
                  disabled={!current || stale || base.log_level == null} />
              </Field>
              {LIMITS.map((spec) => {
                const value = valueFor(spec.key);
                const present = base[spec.key] != null;
                const bytes = spec.key === 'max_response_bytes';
                return (
                  <Field key={spec.key} label={t(spec.label)} orientation="horizontal"
                    description={present ? t(spec.description) : t('settings.notReportedByDaemon')}
                    hint={`${show(spec.key, spec.min)}–${show(spec.key, spec.max)}`}
                    error={errorFor(spec)}>
                    {bytes ? (
                      <ByteSizeInput value={typeof value === 'number' ? value : null}
                        onChange={(next) => edit(spec.key, next)}
                        defaultUnit={pickByteUnit(base.max_response_bytes ?? null, ['B', 'KiB', 'MiB'])}
                        units={['B', 'KiB', 'MiB']} min={spec.min} max={spec.max} required
                        disabled={!current || stale || !present} showValidity={false}
                        showMessage={false} unitLabel={t('settings.bytesUnit')} />
                    ) : (
                      <NumberInput value={typeof value === 'number' ? value : null}
                        onValueChange={(next) => edit(spec.key, next)}
                        min={spec.min} max={spec.max} step={1} required
                        disabled={!current || stale || !present} />
                    )}
                  </Field>
                );
              })}
              <FormActions align="between" divider>
                <span className="xtier-settings__status" role="status">
                  {changed.length > 0
                    ? changed.length === 1 ? t('settings.unsaved.one') : t('settings.unsaved.other', { count: changed.length })
                    : t('settings.unsaved.none')}
                </span>
                <Row>
                  {draft && <Button variant="subtle" onClick={() => setDraft(null)}>{t('settings.discard')}</Button>}
                  <Button type="submit" variant="primary"
                    disabled={!current || stale || !valid || changed.length === 0}>{t('settings.review')}</Button>
                </Row>
              </FormActions>
            </form>
          )}
        </CardBody>
      </Card>}
      {shows('limits') && settings && <HostSettings settings={settings} />}
      {/* The Web sign-in account belongs to this node's panel: not shown while another node is managed (16 §2.3). */}
      {shows('account') && !remote && <AccountSettings initiallyOpen={view === 'account'} />}
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'unknown' || outcome === 'applied') setDraft(null);
      }} onApplied={() => { setDraft(null); void refresh(); }} />
    </Screen>
  );
}

function HostSettings({ settings }: { settings: SystemSettings }) {
  const { t } = useT();
  const extra = Object.entries(settings).filter(([key]) => !KEYS.includes(key as Key));
  if (extra.length === 0) return null;
  return (
    <Disclosure title={t('settings.host')} headingLevel={2} variant="contained" size="sm">
      <Table data={extra} rowKey={([key]) => key} layout="auto"
        columns={[
          { key: 'key', header: t('settings.col.setting'), cell: ([key]) => key === 'data_dir' ? t('settings.host.dataDir') : key },
          { key: 'value', header: t('settings.col.value'), cell: ([, value]) => <Code>{typeof value === 'object' ? JSON.stringify(value) : String(value)}</Code> },
          { key: 'access', header: t('settings.col.access'), cell: () => <Badge variant="neutral">{t('settings.readOnly')}</Badge> },
        ]} />
    </Disclosure>
  );
}
