/* ===========================================================================
 * IMPORT A TOKEN: JOIN OR ADOPT (16 §3.8)
 *
 * Someone gave this operator a token. One kind of token serves both uses
 * (11 §11.1), and the importer chooses. Two steps in one dialog:
 *
 *   1  PASTE    the shape is checked here; then the daemon reads the token,
 *               contacts a member it names and previews the join (`dry_run`,
 *               no password needed): which realm, how big, whether it is a
 *               top realm, and that holding the token is being a member.
 *   2  CHOOSE   join this realm, or adopt it into one of this node's realms.
 *               Adopting is offered only for a top realm and only when this
 *               node is a member of a realm to adopt it into (10 §3.2); its
 *               checks (already held, current token, top realm, no cycle, one
 *               realm per node, tree size) come from the daemon's adoption
 *               preview, each passed, blocked or not reached. Then what the
 *               choice means, the Web password again (both routes need a
 *               recent one, 11 §13.2), and the usual review and apply.
 *
 * The token lives in this component's state only. It is not put in the
 * address, in storage, or in any table preference, and it is dropped when the
 * dialog closes or the change is applied. Every request that carries it
 * redacts it from failures.
 * ======================================================================== */
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Banner, Button, DescriptionList, Dialog, Field, FormActions, InlineMessage, PasswordInput, Radio, RadioGroup, Row, Select,
  Spinner, StateMatrix, Steps, Textarea,
} from '@stratum/ui';
import type { StateDimension } from '@stratum/ui';
import {
  confirmPassword, getRealmTrees, getRealms, normaliseToken, realmMutations, type RealmChange, type RealmCheck, type RealmList, type TreeList,
} from '../../api/realms';
import type { MutationResponse } from '../../api/types';
import { describeFailure, type FailureView } from '../../api/errors';
import { useControl } from '../../state/store';
import { useDomainRead } from '../../state/useDomainRead';
import { MutationDialog, useMutationDialog } from '../../components/MutationDialog';
import { FailureNotice } from '../../components/FailureNotice';
import { Word } from '../../components/Word';
import { useT, type MessageKey } from '../../i18n';
import { RealmChangeSummary, realmChangeOf } from './RealmChangeSummary';
import { adoptParents, shortNodeId, shortRealmId } from './realmView';

interface Props {
  open: boolean;
  onClose: () => void;
  /** The realm to open afterwards (the joined realm, or the parent of an adoption), or null when the outcome is not known. */
  onJoined: (realmId: string | null, tab?: string) => void;
}

type Purpose = 'join' | 'adopt';

/** The label column of the token's facts and of both check lists: the longest check name fits on one line. */
const LABEL_WIDTH = '13rem';

const CHECK_LABEL: Record<string, MessageKey> = {
  not_held: 'realm.check.notHeld',
  token_current: 'realm.check.current',
  top_level: 'realm.check.topLevel',
  no_cycle: 'realm.check.noCycle',
  one_realm_per_node: 'realm.check.oneRealmPerNode',
  tree_limit: 'realm.check.treeLimit',
};

export function ImportTokenDialog({ open, onClose, onJoined }: Props) {
  const { t } = useT();
  const { mutate, revision, epoch } = useControl();
  const mutation = useMutationDialog();
  const [step, setStep] = useState(0);
  const [text, setText] = useState('');
  const [shapeError, setShapeError] = useState(false);
  const [checking, setChecking] = useState(false);
  const [preview, setPreview] = useState<RealmChange | null>(null);
  const [failure, setFailure] = useState<FailureView | null>(null);
  const [purpose, setPurpose] = useState<Purpose>('join');
  const [parent, setParent] = useState<string | null>(null);
  const [adoption, setAdoption] = useState<{ parent: string; change: RealmChange } | null>(null);
  const [adoptChecking, setAdoptChecking] = useState(false);
  const [adoptFailure, setAdoptFailure] = useState<FailureView | null>(null);
  const [rechecks, setRechecks] = useState(0);
  const [password, setPassword] = useState('');
  const [confirming, setConfirming] = useState(false);
  const [passwordFailure, setPasswordFailure] = useState<FailureView | null>(null);
  // The realms this node could adopt into: a member, current, not leaving.
  const realms = useDomainRead<RealmList | null>('import-realms', () => open ? getRealms() : Promise.resolve(null), [open, revision, epoch]);
  // Names for the nodes a blocked check lists: the conflict is in this node's own trees.
  const trees = useDomainRead<TreeList | null>('import-trees', () => open ? getRealmTrees() : Promise.resolve(null), [open, revision, epoch]);
  const nodeName = (id: string) => trees.data?.trees.flatMap((view) => view.nodes).find((node) => node.node_id === id)?.display_name || shortNodeId(id);
  const parents = useMemo(() => adoptParents(realms.data?.realms ?? []), [realms.data]);

  const reset = () => {
    setStep(0); setText(''); setShapeError(false); setChecking(false); setPreview(null); setFailure(null);
    setPurpose('join'); setParent(null); setAdoption(null); setAdoptChecking(false); setAdoptFailure(null);
    setPassword(''); setConfirming(false); setPasswordFailure(null);
  };
  const close = () => { reset(); onClose(); };

  const check = async () => {
    const { token, ok } = normaliseToken(text);
    setFailure(null);
    setPreview(null);
    if (!ok) { setShapeError(true); return; }
    setShapeError(false);
    setChecking(true);
    try {
      const response = await mutate<MutationResponse<RealmChange>>(realmMutations.join(token), { dryRun: true });
      setPreview(realmChangeOf(response));
    } catch (error) {
      setFailure(describeFailure(error));
    } finally {
      setChecking(false);
    }
  };

  const join = preview?.join;
  // Adoption takes a top realm only, into a realm this node is a member of.
  const canAdopt = !!join && !join.parent && parents.length > 0;

  // The adoption's checks are the daemon's, asked for each parent chosen.
  // A member answers a few sync requests per joiner at a time, so one is
  // asked for only when the choice settles, and never twice for one parent.
  const asked = useRef<string | null>(null);
  const mutateRef = useRef(mutate);
  mutateRef.current = mutate;
  useEffect(() => {
    if (step !== 1 || purpose !== 'adopt' || !parent || asked.current === parent) return;
    const { token, ok } = normaliseToken(text);
    if (!ok) return;
    asked.current = parent;
    let live = true;
    let done = false;
    setAdoptChecking(true);
    setAdoptFailure(null);
    setAdoption(null);
    mutateRef.current<MutationResponse<RealmChange>>(realmMutations.adopt(parent, token), { dryRun: true })
      .then((response) => { const change = realmChangeOf(response); if (live && change) setAdoption({ parent, change }); })
      .catch((error: unknown) => { if (live) { setAdoptFailure(describeFailure(error)); asked.current = null; } })
      .finally(() => { done = true; if (live) setAdoptChecking(false); });
    return () => {
      live = false;
      // An answer nobody will read is asked for again when the choice returns.
      if (!done) { asked.current = null; setAdoptChecking(false); }
    };
  }, [step, purpose, parent, text, rechecks]);
  // After fixing what blocked it elsewhere (a node leaving a realm), the
  // operator asks again; nothing is asked behind their back.
  const recheck = () => { asked.current = null; setAdoption(null); setRechecks((n) => n + 1); };

  const chooseAdopt = () => {
    setPurpose('adopt');
    if (!parent && parents[0]) setParent(parents[0].realm_id);
  };
  const adoptReady = purpose === 'adopt' && adoption?.parent === parent && !adoption.change.blocked;
  const parentName = (id: string) => parents.find((realm) => realm.realm_id === id)?.name || shortRealmId(id);

  const review = async () => {
    const { token, ok } = normaliseToken(text);
    if (!ok || !password || (purpose === 'adopt' && (!parent || !adoptReady))) return;
    setConfirming(true);
    setPasswordFailure(null);
    try {
      await confirmPassword(password);
      setPassword('');
      // The daemon previewed this change already, by contacting a member the
      // token names. The review shows that answer rather than asking again:
      // a member answers few previews per joiner, so another one at once
      // could be refused.
      if (purpose === 'adopt' && parent && adoption) {
        const checked = { result: adoption.change };
        mutation.open({ revisionScope: 'realm',
          operation: realmMutations.adopt(parent, token),
          title: t('realm.adoptNamed', { name: adoption.change.adopt?.name ?? adoption.change.name ?? '', parent: parentName(parent) }),
          description: t('realm.adoptReview', { parent: parentName(parent) }),
          confirmLabel: t('realm.adopt'),
          preview: 'none',
          unpreviewedNotice: t('realm.adoptChecked'),
          summarise: () => <RealmChangeSummary payload={checked} realmNameOf={(id) => id === parent ? parentName(id) : undefined} />,
        });
      } else {
        const checked = { result: preview };
        mutation.open({ revisionScope: 'realm',
          operation: realmMutations.join(token),
          title: t('realm.joinNamed', { name: preview?.join?.name ?? preview?.name ?? '' }),
          description: t('realm.joinReview'),
          confirmLabel: t('realm.join'),
          preview: 'none',
          unpreviewedNotice: t('realm.joinChecked'),
          summarise: () => <RealmChangeSummary payload={checked} />,
        });
      }
    } catch (error) {
      setPasswordFailure(describeFailure(error));
    } finally {
      setConfirming(false);
    }
  };

  const facts = join ? [
    { key: 'realm', label: t('realm.field.name'), value: join.name },
    { key: 'id', label: t('realm.field.id'), value: shortRealmId(join.realm_id) },
    { key: 'members', label: t('realm.col.members'), value: String(join.members) },
    { key: 'top', label: t('realm.field.topLevel'), value: t(join.parent ? 'realm.no' : 'realm.yes') },
  ] : [];
  const joinChecks: StateDimension[] = join ? [
    { key: 'tree', label: t('realm.check.tree'), value: <Word>{t('realm.check.passed')}</Word>, status: 'ok' },
    { key: 'limit', label: t('realm.check.limit'), value: <Word>{t('realm.check.passed')}</Word>, status: 'ok' },
    { key: 'current', label: t('realm.check.current'), value: <Word>{t('realm.check.passed')}</Word>, status: 'ok' },
  ] : [];
  const checkRow = (check: RealmCheck): StateDimension => {
    const label = CHECK_LABEL[check.check] ? t(CHECK_LABEL[check.check]!) : check.check;
    if (check.state === 'pass') return { key: check.check, label, value: <Word>{t('realm.check.passed')}</Word>, status: 'ok' };
    if (check.state === 'blocked') {
      const nodes = (check.nodes ?? []).map(nodeName).join(t('bulk.separator'));
      return { key: check.check, label, status: 'failed',
        value: <Word>{nodes ? t('realm.check.blockedNodes', { nodes }) : t('realm.check.blocked')}</Word>,
        ...(check.error_code ? { note: check.error_code } : {}) };
    }
    return { key: check.check, label, value: <Word>{t('realm.check.notReached')}</Word>, status: 'unknown' };
  };
  const adoptChecks = adoption?.parent === parent ? (adoption.change.checks ?? []).map(checkRow) : [];

  return (
    <>
      <Dialog open={open && mutation.spec === null} onOpenChange={(next) => !next && close()} size="lg"
        title={t('realm.import')} description={t('realm.importDescriptionAdopt')}
        footer={<FormActions>
          <Button type="button" variant="subtle" onClick={close}>{t('realm.cancel')}</Button>
          {step === 1 && <Button type="button" variant="default" onClick={() => { setStep(0); setPassword(''); setPasswordFailure(null); }}>{t('realm.back')}</Button>}
          {step === 0 && !join && <Button type="button" variant="primary" loading={checking} onClick={() => void check()}>{t('realm.checkToken')}</Button>}
          {step === 0 && join && <Button type="button" variant="primary" onClick={() => setStep(1)}>{t('realm.next')}</Button>}
          {step === 1 && <Button type="button" variant="primary" loading={confirming}
            disabled={!password || (purpose === 'adopt' && !adoptReady)} onClick={() => void review()}>{t('realm.review')}</Button>}
        </FormActions>}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <Steps size="sm" activeStep={step} label={t('realm.import')} steps={[
            { id: 'paste', label: t('realm.step.paste') },
            { id: 'confirm', label: t('realm.step.purpose') },
          ]} />
          {step === 0 && <>
            <Field label={t('realm.field.token')} description={t('realm.field.tokenHelp')}
              error={shapeError ? t('realm.tokenShape') : undefined}>
              <Textarea monospace fullWidth minRows={4} maxRows={8} value={text} spellCheck={false} autoComplete="off" autoCorrect="off"
                autoCapitalize="off" placeholder="XTJ1-…" onValueChange={(value) => {
                  setText(value); setPreview(null); setFailure(null); setShapeError(false);
                  setAdoption(null); asked.current = null;
                }} />
            </Field>
            {failure && <FailureNotice failure={failure} />}
            {join && <>
              {/* One label width for the facts and the checks, so their values share an edge. */}
              <DescriptionList layout="inline" labelWidth={LABEL_WIDTH} items={facts} />
              <StateMatrix layout="stack" size="sm" labelWidth={LABEL_WIDTH} label={t('realm.preview')} dimensions={joinChecks} />
              <InlineMessage variant="warning">{t('realm.effect.tokenGrantsMembership')}</InlineMessage>
            </>}
          </>}
          {step === 1 && join && <>
            <RadioGroup label={t('realm.purpose')} value={purpose} onValueChange={(value) => value === 'adopt' ? chooseAdopt() : setPurpose('join')}>
              <Radio value="join" description={t('realm.purpose.joinHelp', { name: join.name })}>{t('realm.purpose.join')}</Radio>
              <Radio value="adopt" disabled={!canAdopt}
                description={canAdopt ? t('realm.purpose.adoptHelp', { name: join.name })
                  : join.parent ? t('realm.purpose.adoptNotTop') : t('realm.purpose.adoptNoRealm')}>
                {t('realm.purpose.adopt')}
              </Radio>
            </RadioGroup>
            {purpose === 'join' && (
              <Banner variant="warning" title={t('realm.joinTitle', { name: join.name })}>
                {t('realm.effect.trustEveryMember')}
              </Banner>
            )}
            {purpose === 'adopt' && <>
              <Field label={t('realm.field.adoptInto')} description={t('realm.field.adoptIntoHelp')}>
                <Select value={parent} fullWidth aria-label={t('realm.field.adoptInto')}
                  onChange={(value) => { setParent(value || null); setAdoption(null); }}
                  options={parents.map((realm) => ({ value: realm.realm_id, label: realm.name || shortRealmId(realm.realm_id), description: shortRealmId(realm.realm_id) }))} />
              </Field>
              {adoptChecking && <InlineMessage variant="info"><Spinner size="sm" /> {t('realm.adoptChecking')}</InlineMessage>}
              {adoptFailure && <FailureNotice failure={adoptFailure} variant="inline" />}
              {adoptChecks.length > 0 && <StateMatrix layout="stack" size="sm" labelWidth={LABEL_WIDTH} label={t('realm.adoptChecks')} dimensions={adoptChecks} />}
              {((adoption?.parent === parent && adoption.change.blocked) || adoptFailure) && (
                <Row gap="var(--stratum-space-5)" justify="space-between" wrap={false}>
                  {adoption?.change.blocked ? <InlineMessage variant="danger">{t('realm.adoptBlocked')}</InlineMessage> : <span />}
                  <Button type="button" size="sm" variant="default" loading={adoptChecking} onClick={recheck}>{t('realm.adoptRecheck')}</Button>
                </Row>
              )}
              {adoptReady && parent && (
                <Banner variant="warning" title={t('realm.adoptTitle', { name: join.name, parent: parentName(parent) })}>
                  {t('realm.adoptConsequence', { parent: parentName(parent) })}
                </Banner>
              )}
            </>}
            {(purpose === 'join' || adoptReady) && <>
              <Field label={t('realm.field.password')} description={t(purpose === 'adopt' ? 'realm.field.passwordAdopt' : 'realm.field.passwordJoin')}
                error={passwordFailure ? passwordFailure.title : undefined}>
                <PasswordInput value={password} fullWidth autoComplete="current-password"
                  onChange={(event) => setPassword(event.currentTarget.value)}
                  onKeyDown={(event) => { if (event.key === 'Enter' && password) { event.preventDefault(); void review(); } }} />
              </Field>
              {passwordFailure && passwordFailure.code !== 'webbridge.credential_invalid' && <FailureNotice failure={passwordFailure} variant="inline" />}
            </>}
          </>}
        </div>
      </Dialog>
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') { reset(); onJoined(null); }
      }} onApplied={(result) => {
        const change = realmChangeOf(result);
        const adopted = change?.action === 'realm-adopt';
        mutation.close();
        reset();
        // An adoption lands on the parent's child realms, where the new child shows.
        if (adopted && change?.parent) onJoined(change.parent, 'children');
        else onJoined(change?.realm_id ?? null);
      }} />
    </>
  );
}
