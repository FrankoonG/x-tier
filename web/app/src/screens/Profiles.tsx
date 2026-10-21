import { useEffect, useMemo, useState } from 'react';
import {
  Badge,
  Banner,
  Button,
  Card,
  CardBody,
  CardHeader,
  Code,
  Combobox,
  Drawer,
  EmptyState,
  Field,
  FormActions,
  IconCheck,
  IconPlus,
  IconRefresh,
  IconTrash,
  InlineMessage,
  Input,
  PageHeader,
  PasswordInput,
  Row,
  Screen,
  SegmentedControl,
  Table,
  Tag,
  Tooltip,
} from '@stratum/ui';
import type { BadgeVariant, TableColumn } from '@stratum/ui';
import {
  getXrayProfiles,
  mutations,
  validateXrayProfile,
} from '../api/control';
import { describeFailure, type FailureView } from '../api/errors';
import type { XrayProfile, XrayProfilesResponse } from '../api/types';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { discardProfileDraft, type ProfileKind } from './profileDraft';
import { getCertificates, type CertificateInventory } from '../api/certificates';
import { useT, type MessageKey } from '../i18n';

type SupportedKind = ProfileKind;

interface ValidationResponse {
  ok: true;
  revision: number;
  profile: string;
}

interface ValidationReading {
  revision: number;
}

const SUPPORT: Record<
  SupportedKind,
  {
    label: string;
    role: MessageKey;
    transport: string;
    variant: BadgeVariant;
  }
> = {
  vless: {
    label: 'VLESS',
    role: 'profiles.role.vless',
    transport: 'TCP',
    variant: 'warning',
  },
  socks: {
    label: 'SOCKS5',
    role: 'profiles.role.socks',
    transport: 'TCP CONNECT',
    variant: 'info',
  },
};

const isSupported = (kind: string): kind is SupportedKind => kind === 'vless' || kind === 'socks';

export function Profiles() {
  const { revision, revisionRead, epoch, refresh } = useControl();
  const read = useDomainRead<XrayProfilesResponse>(
    'xray-profiles', getXrayProfiles, [revision, epoch],
  );
  const mutation = useMutationDialog();
  const { t, tx } = useT();
  const certificates = useDomainRead<CertificateInventory>('certificates', getCertificates, [epoch]);

  const [creating, setCreating] = useState(false);
  const [draft, setDraft] = useState(discardProfileDraft);
  const { kind, id, username, credential, submitted } = draft;
  const [security, setSecurity] = useState<'tls' | 'none'>('tls');
  const [serverName, setServerName] = useState('');
  const [trustCertificate, setTrustCertificate] = useState('');
  const [validatingID, setValidatingID] = useState<string | null>(null);
  const [validated, setValidated] = useState<Record<string, ValidationReading>>({});
  const [validationFailure, setValidationFailure] = useState<FailureView | null>(null);

  const profiles = useMemo(
    () =>
      read.data
        ? Object.values(read.data.xray_profiles ?? {}).sort((a, b) => a.id.localeCompare(b.id))
        : null,
    [read.data],
  );

  useEffect(() => {
    setValidated({});
    setValidationFailure(null);
  }, [revision, epoch]);

  const trimmedID = id.trim();
  const trimmedUsername = username.trim();
  const trimmedCredential = credential.trim();
  const idError = submitted && !trimmedID ? t('profiles.err.id') : null;
  const usernameError = submitted && kind === 'socks' && !trimmedUsername
    ? t('profiles.err.username')
    : null;
  const credentialError = submitted && !trimmedCredential
    ? t('profiles.err.credential')
    : null;
  const formReady = Boolean(
    trimmedID && trimmedCredential && (kind === 'vless' || trimmedUsername)
      && (kind !== 'vless' || security === 'none' || (serverName.trim()
        && (!trustCertificate || (certificates.failure === null
          && certificates.data?.certificates.some((cert) => cert.id === trustCertificate))))),
  );
  const replacing = Boolean(profiles?.some((profile) => profile.id === trimmedID));
  const profilesCurrent = isVersionedReadCurrent(revisionRead, revision, read);

  const resetForm = () => {
    setCreating(false);
    setDraft(discardProfileDraft);
    setSecurity('tls'); setServerName(''); setTrustCertificate('');
  };

  const addOperation = () => mutations.xrayProfilePut(
    kind === 'vless'
      ? {
          id: trimmedID,
          kind: 'vless',
          credential: trimmedCredential,
          transport: 'tcp',
          security,
          allowInsecurePlaintext: security === 'none',
          serverName: security === 'tls' ? serverName.trim() : undefined,
          caCertificateId: security === 'tls' ? trustCertificate : undefined,
        }
      : {
          id: trimmedID,
          kind: 'socks',
          username: trimmedUsername,
          credential: trimmedCredential,
        },
  );

  const validate = async (profile: XrayProfile) => {
    setValidatingID(profile.id);
    setValidationFailure(null);
    try {
      const result: ValidationResponse = await validateXrayProfile(profile.id);
      setValidated((current) => ({ ...current, [profile.id]: { revision: result.revision } }));
    } catch (error) {
      setValidated((current) => {
        const next = { ...current };
        delete next[profile.id];
        return next;
      });
      setValidationFailure(describeFailure(error));
    } finally {
      setValidatingID(null);
    }
  };

  const columns: TableColumn<XrayProfile>[] = [
    {
      key: 'id',
      header: t('profiles.col.id'),
      cell: (profile) => <Code variant="plain">{profile.id}</Code>,
    },
    {
      key: 'kind',
      header: t('profiles.col.protocol'),
      width: 180,
      cell: (profile) =>
        isSupported(profile.kind) ? (
          <Tag size="sm" variant={profile.kind === 'vless' && profile.security === 'tls' ? 'info' : SUPPORT[profile.kind].variant}>
            {SUPPORT[profile.kind].label} / {profile.security === 'tls' ? 'TLS' : 'TCP'}
          </Tag>
        ) : (
          <Tag size="sm" variant="danger" outline>
            {profile.kind || t('profiles.unknownKind')}
          </Tag>
        ),
    },
    {
      key: 'use',
      header: t('profiles.col.use'),
      cell: (profile) =>
        isSupported(profile.kind) ? t(SUPPORT[profile.kind].role) : t('profiles.unsupported'),
    },
    {
      key: 'validation',
      header: t('profiles.col.validation'),
      width: 150,
      cell: (profile) => {
        const reading = validated[profile.id];
        return profilesCurrent && reading?.revision === revision ? (
          <Tag size="sm" variant="success" icon={<IconCheck />}>
            {t('profiles.validated')}
          </Tag>
        ) : (
          <span style={{ color: 'var(--stratum-text-subtle)', fontSize: 'var(--stratum-text-xs)' }}>
            {t('profiles.notChecked')}
          </span>
        );
      },
    },
    {
      key: 'actions',
      header: '',
      headerLabel: t('profiles.col.actions'),
      width: 190,
      align: 'end',
      cell: (profile) => (
        <Row gap="var(--stratum-space-3)" wrap={false}>
          <Button
            size="xs"
            variant="default"
            icon={<IconCheck />}
            loading={validatingID === profile.id}
            disabled={validatingID !== null || !profilesCurrent}
            onClick={() => void validate(profile)}
          >
            {t('profiles.validate')}
          </Button>
          <Tooltip
            trigger={
              <Button
                size="xs"
                variant="ghost"
                iconOnly
                icon={<IconTrash />}
                aria-label={t('profiles.removeProfileNamed', { id: profile.id })}
                disabled={!profilesCurrent}
                onClick={() =>
                  mutation.open({
                    operation: mutations.xrayProfileRemove(profile.id),
                    expectedRevision: read.data!.revision,
                    title: t('profiles.removeNamed', { id: profile.id }),
                    description: t('profiles.removeHelp'),
                    confirmLabel: t('profiles.remove'),
                    destructive: true,
                    summarise: () => (
                      <>
                        {tx('profiles.removeConfirm', { id: <Code>{profile.id}</Code> })}
                      </>
                    ),
                  })
                }
              />
            }
          >
            {t('profiles.removeProfile')}
          </Tooltip>
        </Row>
      ),
    },
  ];

  return (
    <Screen
      fill
      header={
        <PageHeader
          title={t('nav.profiles')}
          description={t('profiles.description')}
          meta={
            profiles ? (
              <Badge variant="neutral" size="sm">
                {profiles.length === 1 ? t('profiles.count.one') : t('profiles.count.other', { count: profiles.length })}
              </Badge>
            ) : (
              <Badge variant="unknown" size="sm">
                {t('profiles.notRead')}
              </Badge>
            )
          }
          actions={
            <Button
              size="sm"
              variant="primary"
              icon={<IconPlus />}
              disabled={!profilesCurrent}
              onClick={() => setCreating(true)}
            >
              {t('profiles.add')}
            </Button>
          }
        />
      }
    >
      {profiles?.some((profile) => profile.kind === 'vless' && profile.security !== 'tls') && (
        <Banner variant="warning" size="sm">{t('profiles.plaintextBanner')}</Banner>
      )}

      {read.failure && (
        <FailureNotice
          failure={read.failure}
          actions={
            !read.failure.blocked ? (
              <Button
                size="sm"
                variant="default"
                icon={<IconRefresh />}
                onClick={() => void read.reload()}
              >
                {t('profiles.tryAgain')}
              </Button>
            ) : undefined
          }
        />
      )}

      {validationFailure && <FailureNotice failure={validationFailure} />}

      <Drawer
        open={creating && mutation.spec === null}
        onOpenChange={(open) => !open && resetForm()}
        side="right"
        size="md"
        title={t('profiles.add')}
        footer={
          <FormActions align="end">
            <Button type="button" variant="subtle" onClick={resetForm}>
              {t('profiles.cancel')}
            </Button>
            <Button
              type="submit"
              form="xray-profile-form"
              variant="primary"
              disabled={!formReady || !profilesCurrent}
            >
              {t('profiles.review')}
            </Button>
          </FormActions>
        }
      >
        {creating && (
          <form
            id="xray-profile-form"
            onSubmit={(event) => {
              event.preventDefault();
              setDraft((current) => ({ ...current, submitted: true }));
              if (!formReady || !profilesCurrent) return;
              mutation.open({
                operation: addOperation(),
                expectedRevision: read.data!.revision,
                title: t(replacing ? 'profiles.replaceNamed' : 'profiles.addNamed', { id: trimmedID }),
                description: replacing
                  ? t('profiles.replaceHelp')
                  : undefined,
                confirmLabel: replacing ? t('profiles.replace') : t('profiles.addConfirm'),
                destructive: replacing,
                summarise: () => (
                  <>
                    {tx('profiles.summary', {
                      id: <Code>{trimmedID}</Code>,
                      kind: <Code>{SUPPORT[kind].label}</Code>,
                      transport: kind === 'vless' && security === 'tls' ? t('profiles.tlsOverTcp') : SUPPORT[kind].transport,
                    })}
                  </>
                ),
              });
            }}
            style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}
          >
            {!profilesCurrent && (
              <InlineMessage variant="warning" size="sm">
                {t('profiles.waiting')}
              </InlineMessage>
            )}
            <Field label={t('profiles.type')} required group>
              <SegmentedControl
                label={t('profiles.type')}
                value={kind}
                onValueChange={(value) =>
                  setDraft((current) => ({ ...current, kind: value as SupportedKind }))
                }
                items={[
                  { value: 'vless', children: 'VLESS' },
                  { value: 'socks', children: 'SOCKS5' },
                ]}
                fullWidth
              />
            </Field>

            {kind === 'vless' ? (
              <>
                <Field label={t('profiles.security')} group required>
                  <SegmentedControl label={t('profiles.vlessSecurity')} value={security} fullWidth
                    onValueChange={(value) => setSecurity(value as 'tls' | 'none')}
                    items={[{ value: 'tls', children: 'TLS' }, { value: 'none', children: t('profiles.plaintext') }]} />
                </Field>
                {security === 'tls' ? <>
                  <Field label={t('profiles.serverName')} required description={t('profiles.serverNameHelp')}>
                    <Input value={serverName} onValueChange={setServerName} fullWidth placeholder="node.example.com" />
                  </Field>
                  <Field label={t('profiles.trust')} description={t('profiles.trustHelp')}>
                    <Combobox fullWidth aria-label={t('profiles.trust')} value={trustCertificate || '@system'}
                      onChange={(value) => setTrustCertificate(value === '@system' ? '' : value ?? '')}
                      options={[{ value: '@system', label: t('profiles.systemTrust') }, ...(certificates.data?.certificates ?? []).map((cert) => ({
                        value: cert.id, label: cert.name, description: cert.domains.join(', '),
                      }))]} />
                  </Field>
                  {certificates.failure && <InlineMessage variant="warning">{t('profiles.certsUnread')} <Button size="xs" variant="ghost" onClick={() => void certificates.reload()}>{t('profiles.tryAgain')}</Button></InlineMessage>}
                </> : <InlineMessage variant="warning" size="sm">{t('profiles.plaintextWarning')}</InlineMessage>}
              </>
            ) : (
              <InlineMessage variant="info" size="sm">
                {t('profiles.socksNote')}
              </InlineMessage>
            )}

            <Field
              label={t('profiles.col.id')}
              required
              error={idError}
              description={t('profiles.idHelp')}
            >
              <Input
                value={id}
                onValueChange={(value) =>
                  setDraft((current) => ({ ...current, id: value }))
                }
                placeholder="private-edge"
                invalid={Boolean(idError)}
                required
                fullWidth
              />
            </Field>

            {kind === 'socks' && (
              <Field
                label={t('profiles.socksUsername')}
                required
                error={usernameError}
              >
                <Input
                  value={username}
                  onValueChange={(value) =>
                    setDraft((current) => ({ ...current, username: value }))
                  }
                  autoComplete="off"
                  invalid={Boolean(usernameError)}
                  required
                  fullWidth
                />
              </Field>
            )}

            <Field
              label={kind === 'vless' ? t('profiles.uuidCredential') : t('profiles.socksPassword')}
              required
              error={credentialError}
              description={t('profiles.credentialHelp')}
            >
              <PasswordInput
                key={kind}
                value={credential}
                onValueChange={(value) =>
                  setDraft((current) => ({ ...current, credential: value }))
                }
                onGenerate={(value) =>
                  setDraft((current) => ({ ...current, credential: value }))
                }
                autoComplete="new-password"
                generate
                generateValue={kind === 'vless' ? () => crypto.randomUUID() : undefined}
                generateLabel={kind === 'vless' ? t('profiles.generateUuid') : t('profiles.generatePassword')}
                revealLabel={kind === 'vless' ? t('profiles.showUuid') : t('profiles.showPassword')}
                revealOnGenerate={false}
                placeholder={kind === 'vless' ? t('profiles.uuidPlaceholder') : t('profiles.passwordPlaceholder')}
                spellCheck={false}
                invalid={Boolean(credentialError)}
                required
                fullWidth
              />
            </Field>

            {replacing && (
              <InlineMessage variant="warning" size="sm">
                {tx('profiles.exists', { id: <Code>{trimmedID}</Code> })}
              </InlineMessage>
            )}
          </form>
        )}
      </Drawer>

      <Card variant="outlined" padding="none" fill style={{ flex: 1 }}>
        <CardHeader
          padding="sm"
          headingLevel={2}
          title={t('profiles.stored')}
        />
        <CardBody padding="none" scroll scrollOrientation="both">
          <Table
            data={profiles ?? []}
            columns={columns}
            rowKey={(profile) => profile.id}
            layout="auto"
            density="default"
            stickyHeader
            zebra
            loading={read.pristine && read.loading}
            captionHidden caption={t('profiles.caption')}
            emptyState={
              <EmptyState
                title={read.data ? t('profiles.empty.none') : t('profiles.empty.notRead')}
                headingLevel={3}
                description={
                  read.data
                    ? t('profiles.empty.noneHelp')
                    : t('profiles.empty.notReadHelp')
                }
              />
            }
          />
        </CardBody>
      </Card>

      <MutationDialog
        spec={mutation.spec}
        onClose={(outcome?: 'applied' | 'unknown' | 'not_applied') => {
          mutation.close();
          // Returning from an uncommitted review keeps the editor's draft.
          // An applied or uncertain write ends it so it cannot be resubmitted.
          if (outcome === 'applied' || outcome === 'unknown') resetForm();
        }}
        onApplied={() => {
          resetForm();
          setValidated({});
          setValidationFailure(null);
          void refresh();
        }}
      />
    </Screen>
  );
}
