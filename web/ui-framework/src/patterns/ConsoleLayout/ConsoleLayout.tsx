/* ===========================================================================
 * CONSOLE LAYOUT
 *
 * Three columns: an icon rail, a context panel that belongs to the page on
 * screen, and the content under a slim bar. The panel collapses with a small
 * toggle that straddles its edge, half on either side, centred on the edge's
 * height; collapsed, the toggle sits on the rail's edge instead. Below
 * `narrowQuery` the panel becomes an overlay beside the rail, closed until
 * asked for.
 *
 * The panel is always mounted, only hidden while closed, so content that a
 * page renders into it (a portal target inside `panel`) never loses its home.
 * ======================================================================== */
import { forwardRef, type HTMLAttributes, type ReactNode } from 'react';
import clsx from 'clsx';
import { useControllableState } from '../../hooks/useControllableState';
import { useMediaQuery } from '../../hooks/useMediaQuery';
import { useStratumStrings } from '../../providers/StratumStringsProvider';
import { IconChevronLeft, IconChevronRight } from '../../icons/Icon';
import './ConsoleLayout.css';

export interface ConsoleLayoutProps extends Omit<HTMLAttributes<HTMLDivElement>, 'children'> {
  /** The icon rail; a collapsed `Sidebar` fits. */
  rail: ReactNode;
  /** The context panel's contents. */
  panel: ReactNode;
  /** Accessible name for the panel region; also its heading unless `panelTitle` differs. */
  panelLabel: string;
  /** Heading at the top of the panel. Defaults to `panelLabel`; `null` for none. */
  panelTitle?: ReactNode | null;
  /** The bar above the content: a path on the start side, icon actions on the end. */
  bar?: ReactNode;
  /** Wide screens: whether the panel is open. Uncontrolled when omitted. */
  panelOpen?: boolean;
  defaultPanelOpen?: boolean;
  onPanelOpenChange?: (open: boolean) => void;
  /** Narrow screens: whether the overlay panel is open. */
  overlayOpen?: boolean;
  onOverlayOpenChange?: (open: boolean) => void;
  /** Where the panel turns into an overlay. */
  narrowQuery?: string;
  contentLabel?: string;
  children: ReactNode;
}

export const ConsoleLayout = forwardRef<HTMLDivElement, ConsoleLayoutProps>(function ConsoleLayout(props, ref) {
  const strings = useStratumStrings().consoleLayout;
  const {
    rail, panel, panelLabel, panelTitle, bar, panelOpen, defaultPanelOpen = true, onPanelOpenChange,
    overlayOpen, onOverlayOpenChange, narrowQuery = '(max-width: 767px)', contentLabel = strings.content,
    className, children, ...rest
  } = props;
  const narrow = useMediaQuery(narrowQuery);
  const [wideOpen, setWideOpen] = useControllableState({ value: panelOpen, defaultValue: defaultPanelOpen, onChange: onPanelOpenChange });
  const [overlay, setOverlay] = useControllableState({ value: overlayOpen, defaultValue: false, onChange: onOverlayOpenChange });
  const open = narrow ? overlay : wideOpen;
  const toggle = () => (narrow ? setOverlay(!overlay) : setWideOpen(!wideOpen));

  return (
    <div
      {...rest}
      ref={ref}
      data-stratum="console-layout"
      data-panel-open={open || undefined}
      data-narrow={narrow || undefined}
      className={clsx('stratum-console', className)}
    >
      <div className="stratum-console__rail">{rail}</div>
      <aside className="stratum-console__panel" aria-label={panelLabel} data-open={open || undefined}>
        {panelTitle !== null && <h2 className="stratum-console__panel-title">{panelTitle ?? panelLabel}</h2>}
        {panel}
      </aside>
      <button
        type="button"
        className="stratum-console__toggle"
        aria-label={open ? strings.collapsePanel : strings.expandPanel}
        aria-expanded={open}
        title={open ? strings.collapsePanel : strings.expandPanel}
        onClick={toggle}
      >
        {open ? <IconChevronLeft /> : <IconChevronRight />}
      </button>
      <div className="stratum-console__main">
        {bar && <header className="stratum-console__bar">{bar}</header>}
        <main className="stratum-console__content" aria-label={contentLabel}>{children}</main>
      </div>
    </div>
  );
});

/** A titled group inside the console panel; groups are divided by a rule. */
export function ConsolePanelSection({ title, actions, children, className }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string;
}) {
  return (
    <section className={clsx('stratum-console-section', className)}>
      {(title || actions) && (
        <header className="stratum-console-section__head">
          {title && <h3 className="stratum-console-section__title">{title}</h3>}
          {actions}
        </header>
      )}
      {children}
    </section>
  );
}
