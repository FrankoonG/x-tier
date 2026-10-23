/* ===========================================================================
 * SETTINGS › REACHABILITY › TRANSIT SETTINGS (#/connectivity/transit)
 *
 * The node-local `transit` setting (13 §5.9, 16 §6.7) as one form: whether
 * this node serves as a transit node at all, whether it offers port mapping
 * and on which ports, and, folded under Advanced, the kernel backend for TCP
 * mappings. There is no nesting switch and no announced address: a mapping
 * is answered on the public inbound address this node already publishes
 * (13 §5.8), and a node that serves transit always nests.
 *
 * Full control may change it remotely like any setting (16 §2.3); the panel
 * sends it to the managed node through the one target header.
 *
 * A daemon that does not report the setting through the settings route does
 * not take it there either. The form is then shown read-only with the offer
 * the transit view reports, and says why it cannot be changed here.
 * ======================================================================== */
import { useState } from 'react';
import {
  Button, Card, CardBody, CardHeader, Disclosure, Field, FormActions, InlineMessage, Input, PageHeader, PortRangeInput, Row, Screen,
  SkeletonText, StateMatrix, Switch, Table,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import { getTransit, getTransitSetting, transitSettingMutation, type TransitSetting, type TransitView } from '../../api/transit';
import { useControl } from '../../state/store';
import { useDomainRead } from '../../state/useDomainRead';
import { FailureNotice } from '../../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../../components/MutationDialog';
import { useT, type MessageKey } from '../../i18n';
import { transitChanged, transitDraft, transitIssues, transitSetting, type TransitDraft } from './transitDraft';
import '../settings.css';

export function TransitSettings() {
  const { t } = useT();
  const { revision, epoch, refresh } = useControl();
  const read = useDomainRead<TransitSetting | null>('transit-setting', getTransitSetting, [revision, epoch]);
  // The offer as the transit service reports it: the read-only view when the
  // setting itself is not reported.
  const offer = useDomainRead<TransitView>('transit-offer', getTransit, [revision, epoch]);
  const mutation = useMutationDialog();
  const [draft, setDraft] = useState<{ revision: number; base: TransitSetting; values: TransitDraft } | null>(null);
  const setting = read.data ?? null;
  const base = draft?.base ?? setting;
  const values = draft?.values ?? (setting ? transitDraft(setting) : null);
  const stale = draft !== null && draft.revision !== revision;
  const editable = setting !== null && !stale;
  const issues = values ? transitIssues(values) : [];
  // A field speaks up once it holds something, or once Review was asked for:
  // switching the kernel backend on does not open with five errors.
  const [tried, setTried] = useState(false);
  const issueOf = (field: keyof TransitDraft): string | undefined => {
    if (!tried && values && values[field] === '') return undefined;
    const issue = issues.find((item) => item.field === field);
    return issue ? t(issue.key) : undefined;
  };
  const changed = values && base ? transitChanged(values, base) : false;

  const edit = (patch: Partial<TransitDraft>) => {
    if (!setting || stale) return;
    setDraft((previous) => ({ revision: previous?.revision ?? revision, base: previous?.base ?? setting, values: { ...(previous?.values ?? transitDraft(setting)), ...patch } }));
  };

  const review = () => {
    setTried(true);
    if (!draft || !values || issues.length || !changed || stale) return;
    const next = transitSetting(values);
    const before = draft.base;
    mutation.open({
      operation: transitSettingMutation(next),
      expectedRevision: draft.revision,
      title: t('transitSettings.save'),
      confirmLabel: t('transitSettings.saveConfirm'),
      description: !next.serve && before.serve ? t('transitSettings.serveOffHelp') : undefined,
      summarise: () => {
        const all: { key: string; label: MessageKey; from: string; to: string }[] = [
          { key: 'serve', label: 'transitSettings.serve', from: t(before.serve ? 'transitSettings.on' : 'transitSettings.off'), to: t(next.serve ? 'transitSettings.on' : 'transitSettings.off') },
          { key: 'mapping', label: 'transitSettings.mapping', from: t(before.port_mapping.enabled ? 'transitSettings.on' : 'transitSettings.off'), to: t(next.port_mapping.enabled ? 'transitSettings.on' : 'transitSettings.off') },
          { key: 'range', label: 'transitSettings.range', from: rangeWord(before), to: rangeWord(next) },
          { key: 'kernel', label: 'transitSettings.kernel', from: t(before.kernel ? 'transitSettings.on' : 'transitSettings.off'), to: t(next.kernel ? 'transitSettings.on' : 'transitSettings.off') },
        ];
        const rows = all.filter((row) => row.from !== row.to || (row.key === 'kernel' && JSON.stringify(before.kernel) !== JSON.stringify(next.kernel)));
        const columns: TableColumn<(typeof rows)[number]>[] = [
          { key: 'setting', header: t('settings.col.setting'), cell: (row) => t(row.label) },
          { key: 'current', header: t('settings.col.current'), cell: (row) => row.from },
          { key: 'proposed', header: t('settings.col.proposed'), cell: (row) => row.to },
        ];
        return <Table data={rows} columns={columns} rowKey={(row) => row.key} layout="auto" />;
      },
    });
  };
  const rangeWord = (value: TransitSetting) => {
    const range = value.port_mapping.port_range;
    return range ? (range.first === range.last ? String(range.first) : `${range.first}–${range.last}`) : t('transitSettings.ephemeral');
  };

  const reported = offer.data?.provided;
  return (
    <Screen header={<PageHeader title={t('nav.transitSettings')} description={t('transitSettings.description')} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('net.tryAgain')}</Button>} />}
      {stale && <InlineMessage variant="warning">{t('settings.stale')}</InlineMessage>}
      {!read.failure && !read.loading && setting === null && (
        <InlineMessage variant="info">{t('transitSettings.notReported')}</InlineMessage>
      )}
      <Card variant="outlined">
        <CardHeader headingLevel={2} title={t('transitSettings.card')} />
        <CardBody>
          {read.pristine && read.loading ? <SkeletonText lines={6} /> : setting === null ? (
            <StateMatrix layout="stack" label={t('transitSettings.card')} unobservedLabel={t('realm.notObserved')} dimensions={[
              { key: 'serve', label: t('transitSettings.serve'), value: reported?.available ? t(reported.serve ? 'transitSettings.on' : 'transitSettings.off') : null, status: reported?.serve ? 'ok' : 'inactive' },
              { key: 'mapping', label: t('transitSettings.mapping'), value: reported?.available ? t(reported.port_mapping ? 'transitSettings.on' : 'transitSettings.off') : null, status: reported?.port_mapping ? 'ok' : 'inactive' },
              { key: 'capacity', label: t('transitSettings.capacity'), value: reported?.available ? String(reported.mapping_capacity) : null, status: 'info' },
            ]} />
          ) : values && (
            <form className="xtier-settings" onSubmit={(event) => { event.preventDefault(); review(); }}>
              <Field label={t('transitSettings.serve')} orientation="horizontal" group description={t('transitSettings.serveHelp')}>
                <Switch checked={values.serve} disabled={!editable} onCheckedChange={(serve) => edit({ serve })} aria-label={t('transitSettings.serve')} />
              </Field>
              <Field label={t('transitSettings.mapping')} orientation="horizontal" group description={t('transitSettings.mappingHelp')}>
                <Switch checked={values.mapping} disabled={!editable || !values.serve} onCheckedChange={(mapping) => edit({ mapping })} aria-label={t('transitSettings.mapping')} />
              </Field>
              <Field label={t('transitSettings.range')} orientation="horizontal" description={t('transitSettings.rangeHelp')} error={issueOf('portRange')}>
                <PortRangeInput value={values.portRange} placeholder="40000-40999" disabled={!editable || !values.serve || !values.mapping}
                  onChange={(portRange) => edit({ portRange })} showValidity={false} showMessage={false} showCount={false} fullWidth />
              </Field>
              <Disclosure title={t('transitSettings.advanced')} headingLevel={3} size="sm" defaultOpen={values.kernel}>
                <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
                  <Field label={t('transitSettings.kernel')} orientation="horizontal" group description={t('transitSettings.kernelHelp')}>
                    <Switch checked={values.kernel} disabled={!editable || !values.serve || !values.mapping} onCheckedChange={(kernel) => edit({ kernel })} aria-label={t('transitSettings.kernel')} />
                  </Field>
                  {values.kernel && <>
                    <Field label={t('transitSettings.ingress')} orientation="horizontal" error={issueOf('ingress')}>
                      <Input value={values.ingress} disabled={!editable} spellCheck={false} autoComplete="off" placeholder="eth0" onChange={(event) => edit({ ingress: event.currentTarget.value })} />
                    </Field>
                    <Field label={t('transitSettings.egress')} orientation="horizontal" error={issueOf('egress')}>
                      <Input value={values.egress} disabled={!editable} spellCheck={false} autoComplete="off" placeholder="eth0" onChange={(event) => edit({ egress: event.currentTarget.value })} />
                    </Field>
                    <Field label={t('transitSettings.zone')} orientation="horizontal" error={issueOf('zone')}>
                      <Input value={values.zone} disabled={!editable} inputMode="numeric" onChange={(event) => edit({ zone: event.currentTarget.value })} />
                    </Field>
                    <Field label={t('transitSettings.mark')} orientation="horizontal" error={issueOf('mark')}>
                      <Input value={values.mark} disabled={!editable} inputMode="numeric" onChange={(event) => edit({ mark: event.currentTarget.value })} />
                    </Field>
                    <Field label={t('transitSettings.egressPorts')} orientation="horizontal" description={t('transitSettings.egressPortsHelp')} error={issueOf('egressPorts')}>
                      <PortRangeInput value={values.egressPorts} disabled={!editable} placeholder="50000-50999" onChange={(egressPorts) => edit({ egressPorts })}
                        showValidity={false} showMessage={false} showCount={false} fullWidth />
                    </Field>
                  </>}
                </div>
              </Disclosure>
              <FormActions align="between" divider>
                <span className="xtier-settings__status" role="status">{changed ? t('transitSettings.unsaved') : t('settings.unsaved.none')}</span>
                <Row>
                  {draft && <Button variant="subtle" onClick={() => { setDraft(null); setTried(false); }}>{t('settings.discard')}</Button>}
                  <Button type="submit" variant="primary" disabled={!editable || !changed || (tried && issues.length > 0)}>{t('settings.review')}</Button>
                </Row>
              </FormActions>
            </form>
          )}
        </CardBody>
      </Card>
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'unknown' || outcome === 'applied') setDraft(null);
      }} onApplied={() => { setDraft(null); void refresh(); }} />
    </Screen>
  );
}
