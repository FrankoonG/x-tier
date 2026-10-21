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
    role: string;
    transport: string;
    variant: BadgeVariant;
  }
> = {
  vless: {
    label: 'VLESS',
    role: 'Node interconnect',
    transport: 'TCP',
    variant: 'warning',
  },
  socks: {
    label: 'SOCKS5',
    role: 'Authenticated client proxy',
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
  const idError = submitted && !trimmedID ? 'Profile ID is required.' : null;
  const usernameError = submitted && kind === 'socks' && !trimmedUsername
    ? 'A username is required for authenticated SOCKS5.'
    : null;
  const credentialError = submitted && !trimmedCredential
    ? 'A credential is required.'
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
      header: 'Profile ID',
      cell: (profile) => <Code variant="plain">{profile.id}</Code>,
    },
    {
      key: 'kind',
      header: 'Protocol',
      width: 180,
      cell: (profile) =>
        isSupported(profile.kind) ? (
          <Tag size="sm" variant={profile.kind === 'vless' && profile.security === 'tls' ? 'info' : SUPPORT[profile.kind].variant}>
            {SUPPORT[profile.kind].label} / {profile.security === 'tls' ? 'TLS' : 'TCP'}
          </Tag>
        ) : (
          <Tag size="sm" variant="danger" outline>
            {profile.kind || 'unknown'}
          </Tag>
        ),
    },
    {
      key: 'use',
      header: 'Use',
      cell: (profile) =>
        isSupported(profile.kind) ? SUPPORT[profile.kind].role : 'Unsupported by this build',
    },
    {
      key: 'validation',
      header: 'Validation',
      width: 150,
      cell: (profile) => {
        const reading = validated[profile.id];
        return profilesCurrent && reading?.revision === revision ? (
          <Tag size="sm" variant="success" icon={<IconCheck />}>
            Validated
          </Tag>
        ) : (
          <span style={{ color: 'var(--stratum-text-subtle)', fontSize: 'var(--stratum-text-xs)' }}>
            not checked
          </span>
        );
      },
    },
    {
      key: 'actions',
      header: '',
      headerLabel: 'Profile actions',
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
            Validate
          </Button>
          <Tooltip
            trigger={
              <Button
                size="xs"
                variant="ghost"
                iconOnly
                icon={<IconTrash />}
                aria-label={`Remove profile ${profile.id}`}
                disabled={!profilesCurrent}
                onClick={() =>
                  mutation.open({
                    operation: mutations.xrayProfileRemove(profile.id),
                    expectedRevision: read.data!.revision,
                    title: `Remove ${profile.id}`,
                    description:
                      'A profile still used by a peer or inbound cannot be removed.',
                    confirmLabel: 'Remove',
                    destructive: true,
                    summarise: () => (
                      <>
                        Remove <Code>{profile.id}</Code>? This cannot be undone.
                      </>
                    ),
                  })
                }
              />
            }
          >
            Remove profile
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
          title="Xray profiles"
          description="Transport profiles for node links and client proxies."
          meta={
            profiles ? (
              <Badge variant="neutral" size="sm">
                {profiles.length} {profiles.length === 1 ? 'profile' : 'profiles'}
              </Badge>
            ) : (
              <Badge variant="unknown" size="sm">
                not read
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
              Add profile
            </Button>
          }
        />
      }
    >
      {profiles?.some((profile) => profile.kind === 'vless' && profile.security !== 'tls') && (
        <Banner variant="warning" size="sm">Plaintext VLESS profiles are for private, protected networks only.</Banner>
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
                Try again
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
        title="Add profile"
        footer={
          <FormActions align="end">
            <Button type="button" variant="subtle" onClick={resetForm}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="xray-profile-form"
              variant="primary"
              disabled={!formReady || !profilesCurrent}
            >
              Review change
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
                title: `${replacing ? 'Replace' : 'Add'} ${trimmedID}`,
                description: replacing
                  ? 'This replaces the existing profile, including its credentials.'
                  : undefined,
                confirmLabel: replacing ? 'Replace' : 'Add',
                destructive: replacing,
                summarise: () => (
                  <>
                    Profile <Code>{trimmedID}</Code> will use <Code>{SUPPORT[kind].label}</Code>{' '}
                    with {kind === 'vless' && security === 'tls' ? 'TLS over TCP' : SUPPORT[kind].transport}.
                  </>
                ),
              });
            }}
            style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}
          >
            {!profilesCurrent && (
              <InlineMessage variant="warning" size="sm">
                Waiting for the latest profiles. Your draft is kept.
              </InlineMessage>
            )}
            <Field label="Profile type" required group>
              <SegmentedControl
                label="Profile type"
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
                <Field label="Security" group required>
                  <SegmentedControl label="VLESS security" value={security} fullWidth
                    onValueChange={(value) => setSecurity(value as 'tls' | 'none')}
                    items={[{ value: 'tls', children: 'TLS' }, { value: 'none', children: 'Plaintext' }]} />
                </Field>
                {security === 'tls' ? <>
                  <Field label="Server name" required description="Must match the server certificate.">
                    <Input value={serverName} onValueChange={setServerName} fullWidth placeholder="node.example.com" />
                  </Field>
                  <Field label="Trust certificate" description="Use the system trust store or a certificate from Certificates.">
                    <Combobox fullWidth aria-label="Trust certificate" value={trustCertificate || '@system'}
                      onChange={(value) => setTrustCertificate(value === '@system' ? '' : value ?? '')}
                      options={[{ value: '@system', label: 'System trust store' }, ...(certificates.data?.certificates ?? []).map((cert) => ({
                        value: cert.id, label: cert.name, description: cert.domains.join(', '),
                      }))]} />
                  </Field>
                  {certificates.failure && <InlineMessage variant="warning">Certificates could not be read. <Button size="xs" variant="ghost" onClick={() => void certificates.reload()}>Try again</Button></InlineMessage>}
                </> : <InlineMessage variant="warning" size="sm">Plaintext TCP for private, protected networks only.</InlineMessage>}
              </>
            ) : (
              <InlineMessage variant="info" size="sm">
                Authenticated SOCKS5 over TCP. UDP is not supported.
              </InlineMessage>
            )}

            <Field
              label="Profile ID"
              required
              error={idError}
              description="Used to select this profile in peers and inbounds."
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
                label="SOCKS username"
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
              label={kind === 'vless' ? 'UUID credential' : 'SOCKS password'}
              required
              error={credentialError}
              description="Saved credentials cannot be viewed again."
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
                generateLabel={kind === 'vless' ? 'Generate UUID' : 'Generate password'}
                revealLabel={kind === 'vless' ? 'Show UUID' : 'Show password'}
                revealOnGenerate={false}
                placeholder={kind === 'vless' ? 'Paste or generate a UUID' : 'Enter or generate a password'}
                spellCheck={false}
                invalid={Boolean(credentialError)}
                required
                fullWidth
              />
            </Field>

            {replacing && (
              <InlineMessage variant="warning" size="sm">
                <Code>{trimmedID}</Code> already exists. Continuing will replace its settings and credentials.
              </InlineMessage>
            )}
          </form>
        )}
      </Drawer>

      <Card variant="outlined" padding="none" fill style={{ flex: 1 }}>
        <CardHeader
          padding="sm"
          headingLevel={2}
          title="Stored profiles"
        />
        <CardBody padding="none" scrollOrientation="both">
          <Table
            data={profiles ?? []}
            columns={columns}
            rowKey={(profile) => profile.id}
            layout="auto"
            density="default"
            stickyHeader
            zebra
            loading={read.pristine && read.loading}
            captionHidden caption="Xray transport profiles stored in the configuration"
            emptyState={
              <EmptyState
                title={read.data ? 'No profiles configured' : 'Profiles not read'}
                headingLevel={3}
                description={
                  read.data
                    ? 'Add a profile to use with a peer or inbound.'
                    : 'Profiles are unavailable. Their contents are unknown.'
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
