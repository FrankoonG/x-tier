/* ===========================================================================
 * SELECTION ACTIONS
 *
 * What can be done to the rows checked in a DataTable, shown only while any
 * are checked: the count, a way to clear it, then the actions. It belongs in
 * the page header's actions, before the page's own action (Add), which keeps
 * its place at the edge; a divider separates the two when both are there.
 * ======================================================================== */
import type { ReactNode } from 'react';
import clsx from 'clsx';
import { useStratumStrings } from '../../providers/StratumStringsProvider';
import { Button } from '../../components/Button/Button';
import { IconClose } from '../../icons/Icon';
import './DataTable.css';

export interface SelectionActionsProps {
  /** How many rows are checked. Nothing renders at zero. */
  count: number;
  onClear: () => void;
  /** The actions, as buttons. */
  children: ReactNode;
  className?: string;
}

export function SelectionActions({ count, onClear, children, className }: SelectionActionsProps) {
  const strings = useStratumStrings().dataTable;
  if (count <= 0) return null;
  return (
    <div role="group" aria-label={strings.selectionActions} data-stratum="selection-actions" className={clsx('stratum-selection-actions', className)}>
      <span className="stratum-selection-actions__count" role="status">{strings.selected(count)}</span>
      <Button size="sm" variant="ghost" iconOnly icon={<IconClose />} aria-label={strings.clearSelection} onClick={onClear} />
      {children}
    </div>
  );
}
