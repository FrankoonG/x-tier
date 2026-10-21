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
import './settings.css';

type Key = keyof SettingsPatchInput;
interface SettingSpec {
  key: Key;
  label: string;
  description: string;
  min: number;
  max: number;
}

// These limits mirror settings.Validate; the server remains authoritative.
const LIMITS: SettingSpec[] = [
  { key: 'max_nested_depth', label: 'Maximum nesting depth', description: 'Maximum hops in a path.', min: 1, max: 10 },
  { key: 'max_response_nodes', label: 'Response node ceiling', description: 'Maximum nodes in one response.', min: 1, max: 65536 },
  { key: 'max_response_bytes', label: 'Response size ceiling', description: 'Maximum size of one response.', min: 1, max: 16 * 1024 * 1024 },
  { key: 'max_cache_entries', label: 'Cache entries', description: 'Maximum entries retained by the resolver.', min: 1, max: 100000 },
  { key: 'max_fetch_fan_out', label: 'Fetch fan-out', description: 'Maximum concurrent upstream fetches.', min: 1, max: 64 },
];
const LOG_LEVELS = ['error', 'warn', 'info', 'debug'];
const KEYS: Key[] = ['log_level', ...LIMITS.map((spec) => spec.key)];
const LABELS = Object.fromEntries([['log_level', 'Log level'], ...LIMITS.map((spec) => [spec.key, spec.label])]);

interface Draft {
  revision: number;
  base: SystemSettings;
  values: Partial<Record<Key, string | number | null>>;
}

const displayValue = (key: Key, value: unknown) =>
  value == null ? 'Not reported'
    : key === 'max_response_bytes' && typeof value === 'number' ? formatBytes(value)
      : typeof value === 'number' ? value.toLocaleString() : String(value);

export function Settings() {
  const { revision, revisionRead, epoch, refresh } = useControl();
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
    if (value == null) return 'Enter a value.';
    if (typeof value !== 'number' || !Number.isSafeInteger(value)) return 'Enter a whole number.';
    if (value < spec.min || value > spec.max) {
      return `Enter ${displayValue(spec.key, spec.min)} to ${displayValue(spec.key, spec.max)}.`;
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
      title: 'Save settings',
      confirmLabel: 'Save changes',
      summarise: (payload) => {
        const proposed = (payload as MutationResponse<{ settings: SystemSettings }> | null)?.result?.settings;
        const columns: TableColumn<Key>[] = [
          { key: 'setting', header: 'Setting', cell: (key) => LABELS[key] },
          { key: 'current', header: 'Current', cell: (key) => displayValue(key, draft.base[key]) },
          { key: 'proposed', header: 'Proposed', cell: (key) => displayValue(key, proposed?.[key]) },
        ];
        return <Table data={changed} columns={columns} rowKey={(key) => key} density="default" layout="auto" />;
      },
    });
  }

  return (
    <Screen header={<PageHeader title="Settings" description="Logging and resource limits." />}>
      {read.failure && <FailureNotice failure={read.failure} actions={!read.failure.blocked
        ? <Button size="sm" icon={<IconRefresh />} onClick={() => void read.reload()}>Try again</Button>
        : undefined} />}
      {stale && (
        <InlineMessage variant="warning">
          Settings changed while you were editing. Discard your draft to load the current values.
        </InlineMessage>
      )}
      <Card variant="outlined">
        <CardHeader headingLevel={2} title="Preferences and limits" />
        <CardBody>
          {!settings && read.loading ? <SkeletonText lines={8} /> : !base ? (
            <EmptyState title="Settings unavailable" icon={<IconSettings />} headingLevel={3}
              description="Refresh to try reading them again." />
          ) : (
            <form className="xtier-settings" onSubmit={(event) => { event.preventDefault(); reviewChanges(); }}>
              <Field label="Log level" group orientation="horizontal" description="Detail recorded in the daemon log.">
                <SegmentedControl label="Log level" value={String(valueFor('log_level') ?? '')}
                  onValueChange={(value) => edit('log_level', value)}
                  items={LOG_LEVELS.map((value) => ({ value, children: value }))}
                  disabled={!current || stale || base.log_level == null} />
              </Field>
              {LIMITS.map((spec) => {
                const value = valueFor(spec.key);
                const present = base[spec.key] != null;
                const bytes = spec.key === 'max_response_bytes';
                return (
                  <Field key={spec.key} label={spec.label} orientation="horizontal"
                    description={present ? spec.description : 'Not reported by the daemon.'}
                    hint={`${displayValue(spec.key, spec.min)}–${displayValue(spec.key, spec.max)}`}
                    error={errorFor(spec)}>
                    {bytes ? (
                      <ByteSizeInput value={typeof value === 'number' ? value : null}
                        onChange={(next) => edit(spec.key, next)}
                        defaultUnit={pickByteUnit(base.max_response_bytes ?? null, ['B', 'KiB', 'MiB'])}
                        units={['B', 'KiB', 'MiB']} min={spec.min} max={spec.max} required
                        disabled={!current || stale || !present} showValidity={false}
                        showMessage={false} unitLabel="Response size unit" />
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
                    ? `${changed.length} unsaved ${changed.length === 1 ? 'change' : 'changes'}`
                    : 'No unsaved changes'}
                </span>
                <Row>
                  {draft && <Button variant="subtle" onClick={() => setDraft(null)}>Discard</Button>}
                  <Button type="submit" variant="primary"
                    disabled={!current || stale || !valid || changed.length === 0}>Review changes</Button>
                </Row>
              </FormActions>
            </form>
          )}
        </CardBody>
      </Card>
      {settings && <HostSettings settings={settings} />}
      <AccountSettings />
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'unknown' || outcome === 'applied') setDraft(null);
      }} onApplied={() => { setDraft(null); void refresh(); }} />
    </Screen>
  );
}

function HostSettings({ settings }: { settings: SystemSettings }) {
  const extra = Object.entries(settings).filter(([key]) => !KEYS.includes(key as Key));
  if (extra.length === 0) return null;
  return (
    <Disclosure title="Host configuration" headingLevel={2} variant="contained" size="sm">
      <Table data={extra} rowKey={([key]) => key} layout="auto" density="default"
        columns={[
          { key: 'key', header: 'Setting', cell: ([key]) => key === 'data_dir' ? 'Data directory' : key },
          { key: 'value', header: 'Value', cell: ([, value]) => <Code>{typeof value === 'object' ? JSON.stringify(value) : String(value)}</Code> },
          { key: 'access', header: 'Access', cell: () => <Badge variant="neutral">Read only</Badge> },
        ]} />
    </Disclosure>
  );
}
