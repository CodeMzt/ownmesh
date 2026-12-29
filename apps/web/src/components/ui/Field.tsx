import { useId, useRef, useState, type InputHTMLAttributes, type ReactNode, type RefObject, type SelectHTMLAttributes } from 'react';
import { Icon, type IconName } from '@/components/icons';

function describedBy(...ids: Array<string | undefined>): string | undefined {
  const joined = ids.filter(Boolean).join(' ');
  return joined || undefined;
}

export interface TextFieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'id'> {
  id?: string;
  label: ReactNode;
  hint?: ReactNode;
  error?: ReactNode;
  hideLabel?: boolean;
  leadingIcon?: IconName;
  fieldClassName?: string;
  inputRef?: RefObject<HTMLInputElement | null>;
}

export function TextField({
  id,
  label,
  hint,
  error,
  hideLabel = false,
  leadingIcon,
  fieldClassName,
  className,
  inputRef,
  ...inputProps
}: TextFieldProps) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  const hintId = hint ? `${fieldId}-hint` : undefined;
  const errorId = error ? `${fieldId}-error` : undefined;
  return (
    <div className={['om-field', error ? 'om-field--invalid' : '', fieldClassName].filter(Boolean).join(' ')}>
      <label htmlFor={fieldId} className={hideLabel ? 'om-sr-only' : 'om-field__label'}>
        {label}
      </label>
      <div className={['om-field__control', leadingIcon ? 'om-field__control--icon' : ''].filter(Boolean).join(' ')}>
        {leadingIcon ? <Icon name={leadingIcon} size={16} className="om-field__leading" /> : null}
        <input
          ref={inputRef}
          id={fieldId}
          className={['om-input', className].filter(Boolean).join(' ')}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy(hintId, errorId)}
          {...inputProps}
        />
      </div>
      {hint ? (
        <p id={hintId} className="om-field__hint">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} className="om-field__error" role="alert">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export interface PasswordFieldProps extends Omit<TextFieldProps, 'type' | 'leadingIcon'> {
  showPasswordLabel: string;
  hidePasswordLabel: string;
  autoFocusOnMount?: boolean;
}

export function PasswordField({ showPasswordLabel, hidePasswordLabel, autoFocusOnMount, ...props }: PasswordFieldProps) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="om-password">
      <TextField {...props} type={visible ? 'text' : 'password'} autoFocus={autoFocusOnMount || props.autoFocus} />
      <button
        type="button"
        className="om-iconbtn om-iconbtn--ghost om-password__toggle"
        aria-label={visible ? hidePasswordLabel : showPasswordLabel}
        aria-pressed={visible}
        title={visible ? hidePasswordLabel : showPasswordLabel}
        onClick={() => setVisible((v) => !v)}
      >
        <Icon name={visible ? 'eye-off' : 'eye'} size={16} />
      </button>
    </div>
  );
}

export interface SelectFieldProps extends Omit<SelectHTMLAttributes<HTMLSelectElement>, 'id'> {
  id?: string;
  label: ReactNode;
  hint?: ReactNode;
  error?: ReactNode;
  hideLabel?: boolean;
  fieldClassName?: string;
  children: ReactNode;
}

export function SelectField({ id, label, hint, error, hideLabel = false, fieldClassName, className, children, ...selectProps }: SelectFieldProps) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  const hintId = hint ? `${fieldId}-hint` : undefined;
  return (
    <div className={['om-field', error ? 'om-field--invalid' : '', fieldClassName].filter(Boolean).join(' ')}>
      <label htmlFor={fieldId} className={hideLabel ? 'om-sr-only' : 'om-field__label'}>
        {label}
      </label>
      <div className="om-field__control om-select-wrap">
        <select
          id={fieldId}
          className={['om-select', className].filter(Boolean).join(' ')}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy(hintId)}
          {...selectProps}
        >
          {children}
        </select>
        <Icon name="chevron-down" size={16} className="om-select-wrap__chevron" />
      </div>
      {hint ? (
        <p id={hintId} className="om-field__hint">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={`${fieldId}-error`} className="om-field__error" role="alert">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export interface SearchFieldProps {
  value: string;
  onChange: (value: string) => void;
  label: string;
  placeholder?: string;
  clearLabel: string;
  id?: string;
  className?: string;
  inputRef?: RefObject<HTMLInputElement | null>;
}

export function SearchField({ value, onChange, label, placeholder, clearLabel, id, className, inputRef }: SearchFieldProps) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  const internalRef = useRef<HTMLInputElement | null>(null);
  const ref = inputRef ?? internalRef;
  return (
    <div className={['om-search', className].filter(Boolean).join(' ')}>
      <label htmlFor={fieldId} className="om-sr-only">
        {label}
      </label>
      <Icon name="search" size={16} className="om-search__icon" />
      <input
        ref={ref}
        id={fieldId}
        type="search"
        className="om-search__input"
        value={value}
        placeholder={placeholder}
        onChange={(event) => onChange(event.target.value)}
        autoComplete="off"
        spellCheck={false}
      />
      {value !== '' ? (
        <button type="button" className="om-search__clear" aria-label={clearLabel} title={clearLabel} onClick={() => { onChange(''); ref.current?.focus(); }}>
          <Icon name="x" size={14} />
        </button>
      ) : null}
    </div>
  );
}

export interface CheckboxProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'type'> {
  label: ReactNode;
}

export function Checkbox({ label, className, ...inputProps }: CheckboxProps) {
  return (
    <label className={['om-checkbox', className].filter(Boolean).join(' ')}>
      <input type="checkbox" {...inputProps} />
      <span>{label}</span>
    </label>
  );
}

export interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: ReactNode;
  description?: ReactNode;
  disabled?: boolean;
  id?: string;
  hideLabel?: boolean;
}

export function Switch({ checked, onChange, label, description, disabled = false, id, hideLabel = false }: SwitchProps) {
  const autoId = useId();
  const labelId = `${id ?? autoId}-label`;
  const descId = description ? `${id ?? autoId}-desc` : undefined;
  return (
    <div className={['om-switch-row', disabled ? 'om-switch-row--disabled' : ''].filter(Boolean).join(' ')}>
      {!hideLabel ? (
        <div className="om-switch-row__text">
          <span id={labelId} className="om-switch-row__label">
            {label}
          </span>
          {description ? (
            <span id={descId} className="om-switch-row__desc">
              {description}
            </span>
          ) : null}
        </div>
      ) : null}
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-labelledby={hideLabel ? undefined : labelId}
        aria-label={hideLabel && typeof label === 'string' ? label : undefined}
        aria-describedby={descId}
        disabled={disabled}
        className="om-switch"
        onClick={() => onChange(!checked)}
      >
        <span className="om-switch__thumb" aria-hidden="true" />
      </button>
    </div>
  );
}
