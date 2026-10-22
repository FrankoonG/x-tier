/* The panel's frame, composed from framework parts: ConsoleLayout, a
 * collapsed Sidebar as the rail, Settings' section list as a Sidebar in the
 * panel, a Breadcrumb path in the bar and icon-only actions beside it. The
 * page on screen fills the rest of the panel through <ConsolePanel>. */
import { useState, type ReactNode } from 'react';
import {
  Breadcrumb, Button, ConsoleLayout, ConsolePanelSection, Flag, IconMoon, IconRefresh, IconSignOut, IconSun, IconSystem,
  Mark, Menu, MenuRadioGroup, MenuRadioItem, SearchInput, Sidebar, StatusDot, Tooltip, useTheme,
} from '@stratum/ui';
import type { FlagCode, SidebarSection } from '@stratum/ui';
import { useControl } from '../state/store';
import { LOCALES, useT, type Locale } from '../i18n';
import { PanelSlotContext } from './panelSlot';
import { useRailPages } from './rail';
import './shell.css';

const FLAGS: Record<Locale, FlagCode> = { en: 'gb', zh: 'cn', ko: 'kr' };

interface ShellProps {
  screen: string;
  view: string | null;
  screenTitle: string;
  onNavigate: (screen: string, view: string | null) => void;
  onSignOut: () => void;
  children: ReactNode;
}

function IconAction({ label, icon, onClick }: { label: string; icon: ReactNode; onClick: () => void }) {
  return (
    <Tooltip trigger={<Button size="sm" variant="ghost" iconOnly icon={icon} aria-label={label} onClick={onClick} />}>
      {label}
    </Tooltip>
  );
}

function LanguageMenu() {
  const { locale, setLocale, t } = useT();
  return (
    <Menu label={t('shell.language')} placement="bottom-end"
      trigger={<Button size="sm" variant="ghost" iconOnly icon={<Flag code={FLAGS[locale]} />} aria-label={t('shell.language')} />}>
      <MenuRadioGroup value={locale} onValueChange={(value) => setLocale(value as Locale)} label={t('shell.language')}>
        {LOCALES.map((item) => (
          <MenuRadioItem key={item.value} value={item.value} textValue={item.label}>
            <span className="xtier-menu-flag"><Flag code={FLAGS[item.value]} />{item.label}</span>
          </MenuRadioItem>
        ))}
      </MenuRadioGroup>
    </Menu>
  );
}

function ThemeMenu() {
  const { preference, setPreference } = useTheme();
  const { t } = useT();
  const icon = preference === 'dark' ? <IconMoon /> : preference === 'light' ? <IconSun /> : <IconSystem />;
  return (
    <Menu label={t('shell.theme.label')} placement="bottom-end"
      trigger={<Button size="sm" variant="ghost" iconOnly icon={icon} aria-label={t('shell.theme.label')} />}>
      <MenuRadioGroup value={preference} onValueChange={(value) => setPreference(value as typeof preference)} label={t('shell.theme.label')}>
        <MenuRadioItem value="light"><span className="xtier-menu-flag"><IconSun />{t('shell.theme.light')}</span></MenuRadioItem>
        <MenuRadioItem value="dark"><span className="xtier-menu-flag"><IconMoon />{t('shell.theme.dark')}</span></MenuRadioItem>
        <MenuRadioItem value="system"><span className="xtier-menu-flag"><IconSystem />{t('shell.theme.system')}</span></MenuRadioItem>
      </MenuRadioGroup>
    </Menu>
  );
}

export function Shell({ screen, view, screenTitle, onNavigate, onSignOut, children }: ShellProps) {
  const { t, stateWord } = useT();
  const { daemon, daemonError, refresh } = useControl();
  const pages = useRailPages();
  const page = pages.find((item) => item.screens.includes(screen)) ?? pages[0]!;
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  const [search, setSearch] = useState('');
  const [overlayOpen, setOverlayOpen] = useState(false);
  const [panelOpen, setPanelOpen] = useState(() => {
    try { return localStorage.getItem('xtier.panel.collapsed') !== '1'; } catch { return true; }
  });
  const go = (target: string, targetView: string | null) => {
    onNavigate(target, targetView);
    setOverlayOpen(false);
  };

  const railSections: SidebarSection[] = [
    { key: 'views', items: pages.filter((item) => !item.foot).map((item) => ({ key: item.key, label: item.title, icon: item.icon })) },
    { key: 'system', placement: 'end', items: pages.filter((item) => item.foot).map((item) => ({ key: item.key, label: item.title, icon: item.icon })) },
  ];
  const needle = search.trim().toLowerCase();
  const navSections: SidebarSection[] = (page.nav ?? []).map((section) => ({
    key: section.key,
    title: section.title,
    items: section.entries
      .filter((entry) => !needle || entry.label.toLowerCase().includes(needle))
      .map((entry) => ({ key: entry.key, label: entry.label, icon: entry.icon })),
  })).filter((section) => section.items.length);
  const navEntries = (page.nav ?? []).flatMap((section) => section.entries);
  const activeEntry = navEntries.find((entry) => entry.screen === screen && (entry.view === view || entry.view === null));

  const crumbs = [
    { id: page.key, label: page.title, onClick: () => go(page.screens[0]!, page.view ?? null) },
    ...(screenTitle !== page.title ? [{ id: screen, label: screenTitle }] : []),
  ];

  return (
    <ConsoleLayout
      panelLabel={page.title}
      panelOpen={panelOpen}
      onPanelOpenChange={(open) => {
        setPanelOpen(open);
        try { localStorage.setItem('xtier.panel.collapsed', open ? '0' : '1'); } catch { /* storage unavailable */ }
      }}
      overlayOpen={overlayOpen}
      onOverlayOpenChange={setOverlayOpen}
      contentLabel={t('shell.content')}
      rail={
        <Sidebar collapsed label={t('shell.sections')} header={<Mark size={22} />} sections={railSections} activeKey={page.key}
          onSelect={(key) => { const target = pages.find((item) => item.key === key)!; go(target.screens[0]!, target.view ?? null); }}
          footer={<StatusDot
            status={daemonError ? 'unknown' : daemon?.state === 'running' ? 'ok' : 'inactive'}
            label={t('shell.daemonLabel', { state: daemonError ? t('shell.notObserved') : daemon ? stateWord(daemon.state) : t('shell.unread') })}
            size="sm" />} />
      }
      panel={
        <>
          {page.nav && (
            <ConsolePanelSection>
              <SearchInput size="sm" value={search} onChange={(event) => setSearch(event.currentTarget.value)} onSearch={setSearch}
                placeholder={page.navSearchLabel} aria-label={page.navSearchLabel} />
              <Sidebar className="xtier-panel-nav" label={page.title} sections={navSections} activeKey={activeEntry?.key}
                onSelect={(key) => { const entry = navEntries.find((item) => item.key === key)!; go(entry.screen, entry.view); }} />
            </ConsolePanelSection>
          )}
          <div ref={setSlot} className="xtier-panel-slot" />
          {page.footnote && <ConsolePanelSection><span className="xtier-panel-footnote">{page.footnote}</span></ConsolePanelSection>}
        </>
      }
      bar={
        <>
          <Breadcrumb items={crumbs} className="xtier-bar-path" />
          <div className="xtier-bar-actions">
            <IconAction label={t('shell.refresh')} icon={<IconRefresh />} onClick={() => void refresh()} />
            <LanguageMenu />
            <ThemeMenu />
            <IconAction label={t('shell.signOut')} icon={<IconSignOut />} onClick={onSignOut} />
          </div>
        </>
      }
    >
      <PanelSlotContext.Provider value={slot}>{children}</PanelSlotContext.Provider>
    </ConsoleLayout>
  );
}
