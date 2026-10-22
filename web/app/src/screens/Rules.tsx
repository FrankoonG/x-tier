import { useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, Card, CardBody, CardHeader, Code, Drawer, EmptyState, FormActions, IconMore, IconPlus, IconRefresh, InlineMessage,
  Menu, MenuItem, MenuSeparator, PageHeader, Row, Screen, SearchInput, Switch, Table,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import { getRules, ruleMutations, type RoutingRule, type RulesResponse } from '../api/rules';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { RuleEditor } from './rules/RuleEditor';
import { RuleTester } from './rules/RuleTester';
import { ActionBadge, MatchCell, routeName, RuleSummary, SelectorCell } from './rules/RuleCells';
import { Facts, Muted } from './rules/Facts';
import { buildRuleInput, newRuleDraft, type RuleDraft } from './rules/ruleDraft';
import { useShows } from '../shell/view';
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
  const catalog = read.data;
  const rules = catalog?.rules ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === catalog?.revision
    && (!editing?.existing || rules?.some((rule) => rule.id === editing.existing!.id));

  const sorted = useMemo(() => [...(rules ?? [])].sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id)), [rules]);
  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    if (!search) return sorted;
    return sorted.filter((rule) => [rule.id, rule.name, ...rule.targets].some((value) => value.toLowerCase().includes(search)));
  }, [sorted, query]);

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

  const columns: TableColumn<RoutingRule>[] = [
    { key: 'priority', header: t('rules.col.priority'), width: 88, align: 'end', cell: (rule) => (
      <span style={{ fontVariantNumeric: 'tabular-nums', color: rule.enabled ? undefined : 'var(--stratum-text-muted)' }}>{rule.priority}</span>
    ) },
    { key: 'rule', header: t('rules.col.rule'), width: 210, cell: (rule) => (
      <div style={{ display: 'grid', gap: 2, minInlineSize: 0 }}>
        <strong style={{ color: rule.enabled ? undefined : 'var(--stratum-text-muted)' }}>{rule.name}</strong>
        {rule.name !== rule.id && <Code variant="plain" style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)', whiteSpace: 'nowrap' }}>{rule.id}</Code>}
      </div>
    ) },
    { key: 'match', header: t('rules.col.match'), cell: (rule) => <MatchCell rule={rule} /> },
    { key: 'selectors', header: t('rules.col.appliesTo'), width: 200, cell: (rule) => catalog ? <SelectorCell rule={rule} catalog={catalog} /> : null },
    { key: 'action', header: t('rules.col.action'), width: 160, cell: (rule) => <ActionBadge action={rule.action} routeName={routeName(catalog, rule.route_intent_id)} /> },
    { key: 'enabled', header: t('rules.col.enabled'), width: 90, cell: (rule) => (
      <Switch checked={rule.enabled} aria-label={t('rules.enableNamed', { name: label(rule) })} disabled={!current} onCheckedChange={(enabled) => reviewState(rule, enabled)} />
    ) },
    { key: 'actions', header: '', headerLabel: t('rules.col.actions'), width: 58, align: 'end', cell: (rule) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={t('rules.actionsFor', { name: label(rule) })} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(rule)}>{t('rules.edit')}</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(rule)}>{t('rules.delete')}</MenuItem>
      </Menu>
    ) },
  ];

  const total = rules?.length ?? 0;
  const atLimit = catalog ? total >= catalog.max_rules : false;

  return (
    <Screen header={<PageHeader title={t('nav.rules')} description={t('rules.description')}
      meta={rules ? <Badge size="sm">{total === 1 ? t('rules.countOne') : t('rules.countMany', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('rules.notRead')}</Badge>}
      actions={<Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current || atLimit} onClick={() => openEditor(null)}>{t('rules.add')}</Button>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('rules.tryAgain')}</Button>} />}

      {shows('list') && <Card variant="outlined" padding="none">
        <CardHeader title={t('nav.rules')} headingLevel={2} padding="sm"
          description={catalog ? <>{t('rules.order')} {atLimit ? <Muted>{t('rules.limitReached', { max: catalog.max_rules })}</Muted> : null}</> : undefined}
          actions={<Button variant="ghost" size="sm" icon={<IconRefresh />} loading={read.loading}
            onClick={() => { void read.reload(); void refresh(); }}>{t('rules.refresh')}</Button>} />
        {total > 0 && (
          <div style={{ padding: 'var(--stratum-space-5) var(--stratum-space-6)', borderBlockEnd: '1px solid var(--stratum-border-subtle)' }}>
            <SearchInput value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
              aria-label={t('rules.filter')} placeholder={t('rules.filterPlaceholder')} size="sm" style={{ inlineSize: 'min(100%, 22rem)' }} />
          </div>
        )}
        {visible.length || (read.pristine && read.loading)
          ? <CardBody padding="none" scroll scrollOrientation="both">
              <Table data={visible} columns={columns} rowKey={(rule) => rule.id} density="default" stickyHeader
                loading={read.pristine && read.loading} aria-label={t('rules.table')} />
            </CardBody>
          : <CardBody padding="sm">
              <EmptyState headingLevel={3} size="sm"
                title={t(rules === null ? 'rules.empty.notRead' : rules.length ? 'rules.empty.noMatch' : 'rules.empty.none')}
                description={t(rules === null ? 'rules.empty.unknown' : rules.length ? 'rules.empty.tryOther' : 'rules.empty.inboundRoute')}
                actions={rules !== null && !rules.length ? <Button variant="primary" disabled={!current} onClick={() => openEditor(null)}>{t('rules.add')}</Button> : undefined} />
            </CardBody>}
      </Card>}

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
      }} onApplied={() => { closeEditor(); void refresh(); }} />
    </Screen>
  );
}
