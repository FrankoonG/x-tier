import { useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, Code, DataTable, Drawer, EmptyState, FacetMenu, FormActions, IconMore, IconPlus, InlineMessage,
  Menu, MenuItem, MenuSeparator, PageHeader, Row, Screen, SearchInput, SelectionActions, Switch,
} from '@stratum/ui';
import type { DataTableColumn } from '@stratum/ui';
import { getRules, ruleMutations, type RoutingRule, type RulesResponse } from '../api/rules';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { reviewBulk } from '../components/bulkReview';
import { RuleEditor } from './rules/RuleEditor';
import { RuleTester } from './rules/RuleTester';
import { ActionBadge, MatchCell, routeName, RuleSummary, SelectorCell } from './rules/RuleCells';
import { Facts, Muted } from './rules/Facts';
import { buildRuleInput, newRuleDraft, type RuleDraft } from './rules/ruleDraft';
import { useShows } from '../shell/view';
import { useTablePrefs } from '../state/useTablePrefs';
import { useT } from '../i18n';

interface Editing {
  existing: RoutingRule | null;
  revision: number;
  draft: RuleDraft;
}

export function Rules() {
  const { revision, revisionRead, epoch, refresh } = useControl();
  const shows = useShows();
  const { t } = useT();
  const read = useDomainRead<RulesResponse>('rules', getRules, [revision, epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [statusFacets, setStatusFacets] = useState<Set<'enabled' | 'disabled'>>(new Set());
  const [actionFacets, setActionFacets] = useState<Set<string>>(new Set());
  // Rows checked for an action on several at once.
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const prefs = useTablePrefs('rules');
  const catalog = read.data;
  const rules = catalog?.rules ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === catalog?.revision
    && (!editing?.existing || rules?.some((rule) => rule.id === editing.existing!.id));

  const sorted = useMemo(() => [...(rules ?? [])].sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id)), [rules]);
  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return sorted.filter((rule) => {
      if (statusFacets.size && !statusFacets.has(rule.enabled ? 'enabled' : 'disabled')) return false;
      if (actionFacets.size && !actionFacets.has(rule.action)) return false;
      return !search || [rule.id, rule.name, ...rule.targets].some((value) => value.toLowerCase().includes(search));
    });
  }, [sorted, query, statusFacets, actionFacets]);

  const label = (rule: RoutingRule) => rule.name || rule.id;
  const openEditor = (existing: RoutingRule | null) => {
    if (!current || !catalog) return;
    setEditing({ existing, revision: catalog.revision, draft: newRuleDraft(existing, catalog) });
    setFormError(null);
  };
  const closeEditor = () => { setEditing(null); setFormError(null); };

  const review = (spec: Parameters<typeof mutation.open>[0]) => { if (current) mutation.open(spec); };
  const reviewState = (rule: RoutingRule, enabled: boolean) => review({
    operation: ruleMutations.state(rule.id, enabled), expectedRevision: catalog!.revision,
    title: t(enabled ? 'rules.enableNamed' : 'rules.disableNamed', { name: label(rule) }), confirmLabel: t(enabled ? 'rules.enable' : 'rules.disable'),
    description: t(enabled ? 'rules.enableHelp' : 'rules.disableHelp'),
    summarise: (payload) => <RuleSummary payload={payload} catalog={catalog} />,
  });
  const reviewRemove = (rule: RoutingRule) => review({
    operation: ruleMutations.remove(rule.id), expectedRevision: catalog!.revision, destructive: true,
    title: t('rules.deleteNamed', { name: label(rule) }), confirmLabel: t('rules.delete'),
    description: t('rules.deleteHelp'),
    summarise: () => <Facts items={[
      { label: t('rules.f.rule'), value: <><strong>{rule.name}</strong> <Code variant="plain">{rule.id}</Code></> },
      { label: t('rules.f.priority'), value: rule.priority },
      { label: t('rules.f.action'), value: <ActionBadge action={rule.action} routeName={routeName(catalog, rule.route_intent_id)} /> },
    ]} />,
  });

  type Bulk = 'enable' | 'disable' | 'delete';
  const checkedRules = sorted.filter((rule) => checked.has(rule.id));
  const bulkTargets = (kind: Bulk) => kind === 'enable' ? checkedRules.filter((rule) => !rule.enabled)
    : kind === 'disable' ? checkedRules.filter((rule) => rule.enabled) : checkedRules;
  const bulk = (kind: Bulk) => reviewBulk({
    targets: bulkTargets(kind), label, expectedRevision: catalog?.revision, destructive: kind === 'delete',
    operation: (rule) => kind === 'delete' ? ruleMutations.remove(rule.id) : ruleMutations.state(rule.id, kind === 'enable'),
    single: (rule) => kind === 'delete' ? reviewRemove(rule) : reviewState(rule, kind === 'enable'),
    title: (count) => t(`rules.bulk.${kind}`, { count }),
    confirmLabel: t(kind === 'enable' ? 'rules.enable' : kind === 'disable' ? 'rules.disable' : 'rules.delete'),
    help: t(kind === 'enable' ? 'rules.enableHelp' : kind === 'disable' ? 'rules.disableHelp' : 'rules.deleteHelp'),
  }, review, t);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent || !catalog) return;
    try {
      const input = buildRuleInput(editing.draft, editing.existing, catalog, t);
      const create = !editing.existing;
      mutation.open({
        operation: ruleMutations.put(input, create), expectedRevision: editing.revision,
        title: t(create ? 'rules.addNamed' : 'rules.updateNamed', { name: input.name }),
        confirmLabel: t(create ? 'rules.add' : 'rules.applyChanges'),
        summarise: (payload) => <RuleSummary payload={payload} catalog={catalog} />,
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t('rules.checkFields'));
    }
  };

  // Rules keep evaluation order unless the reader sorts a column.
  const columns: DataTableColumn<RoutingRule>[] = [
    { key: 'priority', header: t('rules.col.priority'), width: 88, align: 'end', value: (rule) => rule.priority, cell: (rule) => (
      <span style={{ fontVariantNumeric: 'tabular-nums', color: rule.enabled ? undefined : 'var(--stratum-text-muted)' }}>{rule.priority}</span>
    ) },
    { key: 'rule', header: t('rules.col.rule'), width: 210, value: label, hideable: false, cell: (rule) => (
      <div style={{ display: 'grid', gap: 2, minInlineSize: 0 }}>
        <strong style={{ color: rule.enabled ? undefined : 'var(--stratum-text-muted)' }}>{rule.name}</strong>
        {rule.name !== rule.id && <Code variant="plain" style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)', whiteSpace: 'nowrap' }}>{rule.id}</Code>}
      </div>
    ) },
    { key: 'match', header: t('rules.col.match'), cell: (rule) => <MatchCell rule={rule} /> },
    { key: 'selectors', header: t('rules.col.appliesTo'), width: 200, cell: (rule) => catalog ? <SelectorCell rule={rule} catalog={catalog} /> : null },
    { key: 'action', header: t('rules.col.action'), width: 160, value: (rule) => rule.action, cell: (rule) => <ActionBadge action={rule.action} routeName={routeName(catalog, rule.route_intent_id)} /> },
    { key: 'enabled', header: t('rules.col.enabled'), width: 90, hideable: false, cell: (rule) => (
      <Switch checked={rule.enabled} aria-label={t('rules.enableNamed', { name: label(rule) })} disabled={!current} onCheckedChange={(enabled) => reviewState(rule, enabled)} />
    ) },
    { key: 'actions', header: '', headerLabel: t('rules.col.actions'), width: 58, align: 'end', hideable: false, cell: (rule) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={t('rules.actionsFor', { name: label(rule) })} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(rule)}>{t('rules.edit')}</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(rule)}>{t('rules.delete')}</MenuItem>
      </Menu>
    ) },
  ];

  const total = rules?.length ?? 0;
  const atLimit = catalog ? total >= catalog.max_rules : false;

  const filtering = statusFacets.size > 0 || actionFacets.size > 0 || query.trim() !== '';
  const count = (match: (rule: RoutingRule) => boolean) => rules ? rules.filter(match).length : null;
  const toolbar = (
    <>
      <SearchInput size="sm" value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
        placeholder={t('rules.filterPlaceholder')} aria-label={t('rules.filter')} />
      <FacetMenu label={t('console.facet.status')} value={[...statusFacets]} onChange={(next) => setStatusFacets(new Set(next))} options={[
        { value: 'enabled', label: t('net.enabled'), count: count((rule) => rule.enabled) },
        { value: 'disabled', label: t('net.disabled'), count: count((rule) => !rule.enabled) },
      ]} />
      <FacetMenu label={t('rules.col.action')} value={[...actionFacets]} onChange={(next) => setActionFacets(new Set(next))} options={[
        { value: 'route', label: t('rules.action.route'), count: count((rule) => rule.action === 'route') },
        { value: 'direct', label: t('rules.action.direct'), count: count((rule) => rule.action === 'direct') },
        { value: 'block', label: t('rules.action.block'), count: count((rule) => rule.action === 'block') },
      ]} />
      {filtering && (
        <Button size="sm" variant="ghost" onClick={() => { setStatusFacets(new Set()); setActionFacets(new Set()); setQuery(''); }}>{t('console.clearFilters')}</Button>
      )}
    </>
  );

  return (
    <Screen header={<PageHeader title={t('nav.rules')}
      description={<>{t('rules.description')} {t('rules.order')} {catalog && atLimit ? <Muted>{t('rules.limitReached', { max: catalog.max_rules })}</Muted> : null}</>}
      meta={rules ? <Badge size="sm">{total === 1 ? t('rules.countOne') : t('rules.countMany', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('rules.notRead')}</Badge>}
      actions={shows('list') && <>
        <SelectionActions count={checked.size} onClear={() => setChecked(new Set())}>
          <Button size="sm" disabled={!current || !bulkTargets('enable').length} onClick={() => bulk('enable')}>{t('rules.enable')}</Button>
          <Button size="sm" disabled={!current || !bulkTargets('disable').length} onClick={() => bulk('disable')}>{t('rules.disable')}</Button>
          <Button size="sm" variant="danger-subtle" disabled={!current} onClick={() => bulk('delete')}>{t('rules.delete')}</Button>
        </SelectionActions>
        <Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current || atLimit} onClick={() => openEditor(null)}>{t('rules.add')}</Button>
      </>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('rules.tryAgain')}</Button>} />}

      {shows('list') && (
        <DataTable data={visible} columns={columns} rowKey={(rule) => rule.id} {...prefs} stackBelow={720} toolbar={toolbar}
          selected={checked} onSelectedChange={setChecked} labelSelectRow={(rule) => t('rules.selectNamed', { name: label(rule) })}
          resetPageKey={`${query}|${[...statusFacets].join()}|${[...actionFacets].join()}`}
          onRowClick={(rule) => openEditor(rule)} activeRowKey={editing?.existing?.id ?? null}
          loading={read.pristine && read.loading} aria-label={t('rules.table')}
          emptyState={<EmptyState headingLevel={3}
            title={t(rules === null ? 'rules.empty.notRead' : rules.length ? 'rules.empty.noMatch' : 'rules.empty.none')}
            description={t(rules === null ? 'rules.empty.unknown' : rules.length ? 'rules.empty.tryOther' : 'rules.empty.inboundRoute')}
            actions={rules !== null && !rules.length ? <Button variant="primary" disabled={!current} onClick={() => openEditor(null)}>{t('rules.add')}</Button> : undefined} />} />
      )}

      {shows('test') && <RuleTester catalog={catalog} />}

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? t('rules.editNamed', { name: label(editing.existing) }) : t('rules.add')}
        footer={<FormActions style={{ inlineSize: '100%' }}><Button type="button" variant="subtle" onClick={closeEditor}>{t('rules.cancel')}</Button>
          <Button type="submit" form="rule-editor" variant="primary" disabled={!editorCurrent}>{t('rules.review')}</Button></FormActions>}>
        {editing && catalog && <form id="rule-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            <Row gap="var(--stratum-space-4)" align="center">
              <span>{t('rules.stale')}</span>
              <Button type="button" size="xs" variant="ghost" disabled={!current}
                onClick={() => openEditor(editing.existing ? rules?.find((rule) => rule.id === editing.existing!.id) ?? null : null)}>{t('rules.reload')}</Button>
            </Row>
          </InlineMessage>}
          <RuleEditor existing={editing.existing} draft={editing.draft} catalog={catalog}
            onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
          {formError && <InlineMessage variant="danger">{formError}</InlineMessage>}
        </form>}
      </Drawer>
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') closeEditor();
      }} onApplied={() => { closeEditor(); setChecked(new Set()); void refresh(); }} />
    </Screen>
  );
}
