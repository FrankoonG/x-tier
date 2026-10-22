/* ===========================================================================
 * FACET MENU
 *
 * The same facets as FacetList, folded into a toolbar button: the button
 * names the facet and counts what is checked, the menu holds the options with
 * their counts. Toggling an option keeps the menu open; nothing checked means
 * no narrowing.
 * ======================================================================== */
import clsx from 'clsx';
import { useStratumStrings } from '../../providers/StratumStringsProvider';
import { Button, type ButtonSize } from '../Button/Button';
import { Menu, MenuCheckboxItem, MenuItem, MenuSeparator } from '../Menu/Menu';
import { IconChevronDown } from '../../icons/Icon';
import type { FacetOption } from './FacetList';
import './FacetList.css';

export interface FacetMenuProps<T extends string> {
  /** The facet's name, on the button and as the menu's accessible name. */
  label: string;
  options: readonly FacetOption<T>[];
  /** The checked values. */
  value: readonly T[];
  onChange: (next: T[]) => void;
  /** Default `sm`. */
  size?: ButtonSize;
  disabled?: boolean;
  className?: string;
}

export function FacetMenu<T extends string>({ label, options, value, onChange, size = 'sm', disabled, className }: FacetMenuProps<T>) {
  const strings = useStratumStrings().dataTable;
  const checked = new Set(value);
  return (
    <Menu
      label={label}
      placement="bottom-start"
      trigger={
        <Button
          size={size}
          variant="default"
          disabled={disabled}
          className={clsx('stratum-facet-menu', className)}
          data-active={value.length > 0 || undefined}
          iconEnd={<IconChevronDown />}
        >
          {label}
          {value.length > 0 && <span className="stratum-facet-menu__count">{value.length}</span>}
        </Button>
      }
    >
      {options.map((option) => (
        <MenuCheckboxItem
          key={option.value}
          checked={checked.has(option.value)}
          meta={option.count ?? undefined}
          onCheckedChange={(next) => onChange(next
            ? [...value, option.value]
            : value.filter((item) => item !== option.value))}
        >
          {option.label}
        </MenuCheckboxItem>
      ))}
      {value.length > 0 && <MenuSeparator />}
      {value.length > 0 && <MenuItem onSelect={() => onChange([])}>{strings.facetClear}</MenuItem>}
    </Menu>
  );
}
