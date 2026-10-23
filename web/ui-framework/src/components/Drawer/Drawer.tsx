import {
  forwardRef,
  useEffect,
  useId,
  useRef,
  type HTMLAttributes,
  type HTMLProps,
  type ReactNode,
} from 'react';
import {
  FloatingFocusManager,
  FloatingNode,
  FloatingOverlay,
  FloatingPortal,
  FloatingTree,
  useDismiss,
  useFloating,
  useFloatingNodeId,
  useFloatingParentNodeId,
  useInteractions,
  useMergeRefs,
  useRole,
} from '@floating-ui/react';
import clsx from 'clsx';
import { Button } from '../Button/Button';
import { usePresence } from '../../hooks/usePresence';
import { useScrollLock } from '../../hooks/useScrollLock';
import {
  resolveReturnFocusTarget,
  scheduleReturnFocus,
  useIsomorphicLayoutEffect,
} from '../Popover/overlayFocus';
import { useStratumStrings } from '../../providers/StratumStringsProvider';
import { isPressInLayerAbove } from '../_shared/modalLayers';
import './Drawer.css';

export type DrawerSide = 'left' | 'right' | 'top' | 'bottom';
export type DrawerSize = 'sm' | 'md' | 'lg' | 'xl' | 'full';

export interface DrawerProps extends Omit<HTMLAttributes<HTMLDivElement>, 'title'> {
  open: boolean;
  onOpenChange?: (open: boolean) => void;
  /** Edge the sheet is docked to. */
  side?: DrawerSide;
  /** Width for `left`/`right`, height for `top`/`bottom`. */
  size?: DrawerSize;
  /** Accessible name for the sheet. Required — a dialog without one is unusable. */
  title: ReactNode;
  description?: ReactNode;
  footer?: ReactNode;
  /**
   * Controls in the header, after the title and before the close button: the
   * one action that belongs to the thing the sheet shows. Not for form
   * buttons, which go in `footer`.
   */
  actions?: ReactNode;
  /** Allows Escape, an outside press and the close button to close the sheet. */
  dismissible?: boolean;
  /**
   * `false` makes a docked inspector instead of a modal sheet: it renders in
   * place (place it beside the content it inspects, in a flex row), with no
   * scrim, no focus trap, no scroll lock and no outside-press dismissal, so
   * the content next to it stays usable. Focus moves in only when
   * `initialFocusRef` is given. Escape closes it while focus is inside it.
   * Default `true`.
   */
  modal?: boolean;
  /** Defaults to `dismissible`. */
  showCloseButton?: boolean;
  closeLabel?: string;
  /** Keeps `title` as the accessible name but removes it from the visual design. */
  hideTitle?: boolean;
  /**
   * Element focused on open. Defaults to the sheet itself, so a screen reader
   * announces its name and description before its controls.
   */
  initialFocusRef?: { current: HTMLElement | null };
  /**
   * Element focused when the sheet closes. Defaults to whatever had focus at
   * the moment it opened.
   */
  returnFocusRef?: { current: HTMLElement | null };
  children?: ReactNode;
}

const CloseIcon = () => (
  <svg
    viewBox="0 0 16 16"
    width="16"
    height="16"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.6"
    strokeLinecap="round"
    focusable="false"
    aria-hidden="true"
  >
    <path d="m4.5 4.5 7 7M11.5 4.5l-7 7" />
  </svg>
);

/* -------------------------------------------------------------------------- */

const DrawerImpl = forwardRef<HTMLDivElement, DrawerProps>(function DrawerImpl(
  props,
  forwardedRef,
) {
  const strings = useStratumStrings().drawer;
  const {
    open,
    onOpenChange,
    side = 'right',
    size = 'md',
    title,
    description,
    footer,
    actions,
    dismissible = true,
    modal = true,
    showCloseButton,
    closeLabel = strings.close,
    hideTitle = false,
    initialFocusRef,
    returnFocusRef,
    children,
    className,
    ...rest
  } = props;
  const nodeId = useFloatingNodeId();
  const panelRef = useRef<HTMLDivElement | null>(null);
  const capturedReturnRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);
  const generatedId = useId();
  const titleId = `${generatedId}-title`;
  const descriptionId = `${generatedId}-description`;

  const showClose = showCloseButton ?? dismissible;

  // Geometry is LATCHED at open time and reused for the sheet's whole life,
  // including its exit animation.
  //
  // Without this, the exit slides the wrong way. A caller that stores the side
  // in the same state that drives `open` — `const [side, setSide] = useState<
  // Side | null>(null)`, closing with `setSide(null)` — hands us the default
  // `'right'` on the very render that starts the exit, while the sheet is still
  // mounted. A drawer opened from the left then flew out to the right. This is
  // the same class of bug `Dialog` avoids by capturing its origin once, and it
  // has to be solved in the component: any consumer managing state that way
  // would hit it otherwise.
  //
  // Writing a ref during render is normally forbidden here, and this is the
  // narrow exception: the write is IDEMPOTENT. React's concurrent double-invoke
  // stores the same value twice, which is indistinguishable from storing it
  // once. That is precisely what made hy2scale's `count.current++` unsafe and
  // makes this safe.
  const latchedGeometry = useRef({ side, size });
  if (open) latchedGeometry.current = { side, size };
  const effectiveSide = open ? side : latchedGeometry.current.side;
  const effectiveSize = open ? size : latchedGeometry.current.size;

  // On open this runs while `open` is already true but before `usePresence` has
  // mounted the sheet, so the reading is taken before focus is pulled inside.
  useIsomorphicLayoutEffect(() => {
    if (open === wasOpenRef.current) return undefined;
    wasOpenRef.current = open;

    if (open) {
      capturedReturnRef.current = resolveReturnFocusTarget(returnFocusRef);
      return undefined;
    }

    return scheduleReturnFocus({
      target: capturedReturnRef.current,
      panel: panelRef.current,
    });
  }, [open, returnFocusRef]);

  const { refs, context } = useFloating({
    nodeId,
    open,
    onOpenChange: (next, _event, reason) => {
      // A docked inspector shares the page with other controls. Escape pressed
      // in one of those (a select in a toolbar, a search box) is theirs, so it
      // only closes the inspector when focus is inside it or nowhere at all.
      if (!modal && !next && reason === 'escape-key') {
        const active = document.activeElement;
        const inside = active != null && panelRef.current?.contains(active);
        const nowhere = active == null || active === document.body;
        if (!inside && !nowhere) return;
      }
      onOpenChange?.(next);
    },
  });

  const role = useRole(context, { role: 'dialog' });
  const dismiss = useDismiss(context, {
    enabled: dismissible,
    escapeKey: true,
    // A press inside a Dialog (or another sheet) stacked above this one is not
    // a press outside it, even when that layer was rendered as a sibling and
    // so shares no Floating UI tree with this one. Without this, confirming or
    // cancelling a dialog raised over the sheet closed the sheet underneath
    // and threw away its form. See `_shared/modalLayers`.
    outsidePress: modal ? (event) => !isPressInLayerAbove(panelRef.current, event) : false,
    outsidePressEvent: 'mousedown',
    bubbles: { escapeKey: false, outsidePress: false },
  });

  const { getFloatingProps } = useInteractions([role, dismiss]);

  const presence = usePresence(open);

  // Floating UI's own `lockScroll` freezes `document.body` only, which does

  // nothing in an app shell where an inner element is the scroller — the page

  // behind the scrim scrolled freely. This blocks scroll intent outside the

  // panel while leaving the panel's own body scrollable.

  useScrollLock(open && modal, panelRef);
  const setPanelRef = useMergeRefs<HTMLDivElement>([refs.setFloating, panelRef, forwardedRef]);
  const setInlineRef = useMergeRefs<HTMLDivElement>([refs.setFloating, panelRef, forwardedRef, presence.ref]);

  // A docked inspector takes focus only when asked to: it opens beside content
  // the user is still working in, often from a click that should keep focus.
  const { isPresent } = presence;
  useIsomorphicLayoutEffect(() => {
    if (modal || !open || !isPresent) return;
    initialFocusRef?.current?.focus({ preventScroll: true });
  }, [modal, open, isPresent, initialFocusRef]);

  // While a docked inspector is open the user keeps working beside it, so
  // the place to return to on close is wherever they last were outside it,
  // not where they were when it opened.
  useEffect(() => {
    if (modal || !open || returnFocusRef) return undefined;
    const onFocusIn = (event: FocusEvent) => {
      const target = event.target;
      if (target instanceof HTMLElement && !panelRef.current?.contains(target)) {
        capturedReturnRef.current = target;
      }
    };
    document.addEventListener('focusin', onFocusIn);
    return () => document.removeEventListener('focusin', onFocusIn);
  }, [modal, open, returnFocusRef]);

  const headerIsBare = hideTitle && description == null && !showClose && actions == null;

  if (!presence.isPresent) return null;

  const labelledBy = [titleId, rest['aria-labelledby']].filter(Boolean).join(' ') || undefined;
  const describedBy =
    [description != null ? descriptionId : null, rest['aria-describedby']].filter(Boolean).join(' ') ||
    undefined;

  const sheet = (ref: ReturnType<typeof useMergeRefs<HTMLDivElement>>) => (
    <div
      {...getFloatingProps(rest as HTMLProps<HTMLElement>)}
      ref={ref}
      role="dialog"
      aria-modal={modal ? 'true' : undefined}
      tabIndex={-1}
      aria-labelledby={labelledBy}
      aria-describedby={describedBy}
      data-stratum="drawer"
      data-state={presence.state}
      data-side={effectiveSide}
      data-size={effectiveSize}
      data-modal={modal ? undefined : 'false'}
      className={clsx('stratum-drawer', className)}
    >
      <div className="stratum-drawer__header" data-bare={headerIsBare || undefined}>
        <div className="stratum-drawer__heading">
          <h2 id={titleId} className={clsx('stratum-drawer__title', hideTitle && 'stratum-visually-hidden')}>
            {title}
          </h2>
          {description != null && (
            <p id={descriptionId} className="stratum-drawer__description">
              {description}
            </p>
          )}
        </div>

        {actions != null && <div className="stratum-drawer__actions">{actions}</div>}

        {showClose && (
          <Button
            variant="ghost"
            size="sm"
            iconOnly
            aria-label={closeLabel}
            icon={<CloseIcon />}
            className="stratum-drawer__close"
            onClick={() => onOpenChange?.(false)}
          />
        )}
      </div>

      <div className="stratum-drawer__body">{children}</div>

      {footer != null && <div className="stratum-drawer__footer">{footer}</div>}
    </div>
  );

  if (!modal) {
    return <FloatingNode id={nodeId}>{sheet(setInlineRef)}</FloatingNode>;
  }

  return (
    <FloatingNode id={nodeId}>
      <FloatingPortal>
        <FloatingOverlay
          lockScroll
          ref={presence.ref}
          data-stratum="drawer-overlay"
          data-state={presence.state}
          data-side={effectiveSide}
          className="stratum-drawer__overlay"
        >
          <div className="stratum-drawer__scrim" data-state={presence.state} aria-hidden="true" />

          <FloatingFocusManager
            context={context}
            modal
            disabled={!open}
            // The sheet itself, not its first control: a screen reader should
            // read what opened, not "Close, button".
            initialFocus={initialFocusRef ?? panelRef}
            returnFocus={capturedReturnRef}
            restoreFocus
            visuallyHiddenDismiss={dismissible && !showClose ? closeLabel : false}
          >
            {sheet(setPanelRef)}
          </FloatingFocusManager>
        </FloatingOverlay>
      </FloatingPortal>
    </FloatingNode>
  );
});

/**
 * A modal side sheet, or with `modal={false}` a docked inspector.
 *
 * Same contract as `<Dialog>` — focus trap, focus restore, scroll lock,
 * `aria-modal`, labelled by `title` — but docked to an edge and entering by
 * sliding in from it rather than by zooming out of its trigger. Use it when the
 * content is a list or a form long enough that a centred panel would fight the
 * page for vertical space.
 *
 * ACCESSIBILITY NOTES
 * -------------------
 * - Focus moves into the sheet on open and returns to the trigger at close, not
 *   at the end of the slide-out.
 * - Escape closes the innermost layer only, so a popover opened inside the
 *   sheet is dismissed first.
 * - `modal={false}`: no trap, no scrim, no scroll lock, no outside-press
 *   close; focus stays where it was unless `initialFocusRef` is given. On
 *   close, focus inside the inspector returns to the last control used
 *   outside it.
 * - Under `prefers-reduced-motion` the slide collapses to nothing —
 *   `--stratum-motion-distance` zeroes the travel — and the sheet simply fades,
 *   which is the point of the preference: no large translation.
 */
export const Drawer = forwardRef<HTMLDivElement, DrawerProps>(function Drawer(props, ref) {
  const parentId = useFloatingParentNodeId();

  if (parentId === null) {
    return (
      <FloatingTree>
        <DrawerImpl {...props} ref={ref} />
      </FloatingTree>
    );
  }

  return <DrawerImpl {...props} ref={ref} />;
});
