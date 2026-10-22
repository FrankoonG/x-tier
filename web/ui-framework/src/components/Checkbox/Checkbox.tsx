import {
  forwardRef,
  useCallback,
  useEffect,
  useId,
  useRef,
  type ChangeEvent,
  type InputHTMLAttributes,
  type ReactNode,
  type Ref,
} from 'react';
import clsx from 'clsx';
import { useControllableState } from '../../hooks/useControllableState';
import { useFieldControl } from '../Field/Field';
import './Checkbox.css';

export type CheckboxSize = 'sm' | 'md' | 'lg';

export interface CheckboxProps
  extends Omit<
    InputHTMLAttributes<HTMLInputElement>,
    'size' | 'type' | 'checked' | 'defaultChecked'
  > {
  /** Controlled checked state. */
  checked?: boolean;
  /** Initial checked state for the uncontrolled case. */
  defaultChecked?: boolean;
  /** Fires in both controlled and uncontrolled modes. */
  onCheckedChange?: (checked: boolean) => void;
  /**
   * Renders the mixed state and reports `aria-checked="mixed"`.
   *
   * `indeterminate` is a DOM *property* with no HTML attribute, so React cannot
   * set it declaratively — it is applied through a ref effect below.
   */
  indeterminate?: boolean;
  size?: CheckboxSize;
  /** Marks the field invalid. Paired with a thicker border, never colour alone. */
  invalid?: boolean;
  /** Secondary line under the label. Wired up as `aria-describedby`. */
  description?: ReactNode;
  /** Visible label. */
  children?: ReactNode;
}

function assignRef<T>(ref: Ref<T> | undefined, node: T | null): void {
  if (typeof ref === 'function') ref(node);
  else if (ref) (ref as { current: T | null }).current = node;
}

/**
 * Tri-state checkbox built on a real `<input type="checkbox">`.
 *
 * WHY A NATIVE INPUT
 * ------------------
 * A `<div role="checkbox">` loses form participation, native `:checked`
 * semantics, autofill, and the `indeterminate` property that assistive tech
 * reads directly. The input is kept at `opacity: 0` stretched over the painted
 * box, so pointer hits, the tab order and the accessibility tree all come from
 * the platform while the visuals are ours.
 *
 * `aria-checked="mixed"` is set only while `indeterminate` is true, so the
 * explicit ARIA value can never disagree with the host language semantics —
 * an override that contradicts the DOM state is worse than no override.
 *
 * PROP ROUTING
 * ------------
 * `className` and `style` land on the root wrapper; `...rest` lands on the
 * input, because the prop type is the input's (`name`, `required`, `form`,
 * `value` must reach the form control, not a decorative wrapper).
 *
 * THE WHOLE ROW IS THE LABEL
 * --------------------------
 * The root is a `<label for>`, so the box, the gap beside it, the label and the
 * description are one pointer target, as they look. With only the text as the
 * label, a click in the gap or on the description did nothing. Because the
 * description then sits inside the label, the input is named by the label text
 * alone through `aria-labelledby` whenever a description is present —
 * otherwise the implicit name would read the whole paragraph out as the name.
 *
 * INSIDE A FIELD
 * --------------
 * The input adopts the Field's control id, so the Field's `<label for>` names
 * and toggles it, and takes the Field's description, error, invalid and
 * required state. An explicit prop still wins over each.
 */
export const Checkbox = forwardRef<HTMLInputElement, CheckboxProps>(function Checkbox(
  {
    checked,
    defaultChecked = false,
    onCheckedChange,
    onChange,
    indeterminate = false,
    size = 'md',
    invalid: invalidProp,
    disabled = false,
    required,
    description,
    className,
    style,
    children,
    id,
    'aria-required': ariaRequiredProp,
    ...rest
  },
  ref,
) {
  const field = useFieldControl();
  const generatedId = useId();
  const inputId = id ?? field.id ?? `${generatedId}-input`;
  const labelId = `${generatedId}-label`;
  const descriptionId = `${generatedId}-description`;
  const invalid = invalidProp ?? field.invalid;
  // Native `required` only when this control asked for it; a Field's
  // `required` is announced through `aria-required` alone, so the UA's
  // validation bubble never competes with the Field's own error region.
  const ariaRequired = ariaRequiredProp ?? (required || field.required || undefined);

  const [isChecked, setChecked] = useControllableState<boolean>({
    value: checked,
    defaultValue: defaultChecked,
    onChange: onCheckedChange,
  });

  const innerRef = useRef<HTMLInputElement | null>(null);
  const setRefs = useCallback(
    (node: HTMLInputElement | null) => {
      innerRef.current = node;
      assignRef(ref, node);
    },
    [ref],
  );

  // Re-applied when the checked state changes too: activating a checkbox clears
  // `indeterminate` in the DOM, and a consumer that keeps the prop true expects
  // the mixed state to survive.
  useEffect(() => {
    const node = innerRef.current;
    if (node) node.indeterminate = indeterminate;
  }, [indeterminate, isChecked]);

  // A Field label is an accepted name: the input adopts the Field's id above,
  // so the Field's `<label for>` resolves to it.
  if (
    import.meta.env?.DEV &&
    children == null &&
    field.id === undefined &&
    !rest['aria-label'] &&
    !rest['aria-labelledby']
  ) {
    console.error(
      '[stratum] <Checkbox> without children requires `aria-label` or `aria-labelledby`.',
    );
  }

  const state = indeterminate ? 'mixed' : isChecked ? 'checked' : 'unchecked';
  const hasText = children != null || description != null;

  return (
    <label
      htmlFor={inputId}
      data-stratum="checkbox"
      data-size={size}
      data-state={state}
      data-invalid={invalid || undefined}
      data-disabled={disabled || undefined}
      data-has-text={hasText || undefined}
      className={clsx('stratum-checkbox', className)}
      style={style}
    >
      <span className="stratum-checkbox__control">
        <input
          {...rest}
          ref={setRefs}
          id={inputId}
          type="checkbox"
          className="stratum-checkbox__input"
          checked={isChecked}
          disabled={disabled}
          required={required}
          aria-required={ariaRequired}
          aria-checked={indeterminate ? 'mixed' : undefined}
          // Merged, not assigned: written after `{...rest}`, where a bare
          // `undefined` would delete a consumer's own `aria-invalid`.
          aria-invalid={rest['aria-invalid'] ?? (invalid || undefined)}
          aria-describedby={
            clsx(
              field.describedBy,
              rest['aria-describedby'],
              description != null && descriptionId,
            ) || undefined
          }
          // See THE WHOLE ROW IS THE LABEL above.
          aria-labelledby={
            rest['aria-labelledby'] ??
            (children != null && description != null ? labelId : undefined)
          }
          onChange={(event: ChangeEvent<HTMLInputElement>) => {
            setChecked(event.target.checked);
            onChange?.(event);
          }}
        />
        <span className="stratum-checkbox__box" aria-hidden="true">
          <svg className="stratum-checkbox__check" viewBox="0 0 16 16" fill="none">
            <path
              d="M3.5 8.4 6.4 11.3 12.5 5.2"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
          <svg className="stratum-checkbox__dash" viewBox="0 0 16 16" fill="none">
            <path d="M4 8h8" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
          </svg>
        </span>
      </span>

      {hasText && (
        <span className="stratum-checkbox__text">
          {children != null && (
            <span className="stratum-checkbox__label" id={labelId}>
              {children}
            </span>
          )}
          {description != null && (
            <span className="stratum-checkbox__description" id={descriptionId}>
              {description}
            </span>
          )}
        </span>
      )}
    </label>
  );
});
