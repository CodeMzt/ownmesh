import { useState, type ReactNode } from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { RateChart } from '@/components/charts/RateChart';
import { SegmentedControl } from '@/components/ui/SegmentedControl';
import { Dialog } from '@/components/ui/Dialog';
import { ErrorState } from '@/components/ui/States';
import { Switch } from '@/components/ui/Field';
import { I18nProvider } from '@/i18n';
import type { TrafficPoint } from '@/api/types';

function wrap(ui: ReactNode) {
  return render(<I18nProvider initialLocale="en">{ui}</I18nProvider>);
}

describe('SegmentedControl (06 §8.2)', () => {
  function Harness() {
    const [value, setValue] = useState('deny');
    return (
      <SegmentedControl
        ariaLabel="Remote desktop"
        value={value}
        onChange={setValue}
        options={[
          { value: 'deny', label: 'Deny' },
          { value: 'view', label: 'View only' },
          { value: 'control', label: 'Can control' },
        ]}
      />
    );
  }

  it('uses a radiogroup with roving tabindex and arrow-key selection', async () => {
    const user = userEvent.setup();
    wrap(<Harness />);
    const group = screen.getByRole('radiogroup', { name: 'Remote desktop' });
    const radios = within(group).getAllByRole('radio');
    expect(radios.map((r) => r.getAttribute('aria-checked'))).toEqual(['true', 'false', 'false']);
    expect(radios.map((r) => r.tabIndex)).toEqual([0, -1, -1]);
    radios[0].focus();
    await user.keyboard('{ArrowRight}');
    expect(radios[1]).toHaveAttribute('aria-checked', 'true');
    expect(radios[1]).toHaveFocus();
    await user.keyboard('{End}');
    expect(radios[2]).toHaveAttribute('aria-checked', 'true');
    await user.keyboard('{ArrowRight}');
    // Wraps around to the first option.
    expect(radios[0]).toHaveAttribute('aria-checked', 'true');
  });
});

describe('Switch', () => {
  it('exposes role=switch, toggles on click, and respects disabled', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    wrap(
      <div>
        <Switch checked={false} onChange={onChange} label="Clipboard sharing" description="Only with control" />
        <Switch checked onChange={() => undefined} label="Locked" disabled />
      </div>,
    );
    const sw = screen.getByRole('switch', { name: 'Clipboard sharing' });
    expect(sw).toHaveAttribute('aria-checked', 'false');
    expect(sw).toHaveAccessibleDescription('Only with control');
    await user.click(sw);
    expect(onChange).toHaveBeenCalledWith(true);
    const locked = screen.getByRole('switch', { name: 'Locked' });
    expect(locked).toBeDisabled();
    expect(locked).toHaveAttribute('aria-checked', 'true');
  });
});

describe('Dialog accessibility (06 §8.6, §9)', () => {
  function Harness({ onClose }: { onClose: () => void }) {
    const [open, setOpen] = useState(false);
    return (
      <div>
        <button type="button" onClick={() => setOpen(true)}>
          Open dialog
        </button>
        <Dialog
          open={open}
          onClose={() => {
            setOpen(false);
            onClose();
          }}
          title="Revoke device?"
          description="This cannot be undone."
          footer={
            <>
              <button type="button" data-autofocus onClick={() => setOpen(false)}>
                Cancel
              </button>
              <button type="button">Confirm</button>
            </>
          }
        >
          <input aria-label="Type name" />
          <button type="button">Last action</button>
        </Dialog>
      </div>
    );
  }

  it('traps focus inside, marks the background inert, closes on Esc and restores trigger focus', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    render(
      <I18nProvider initialLocale="en">
        <div id="root">
          <Harness onClose={onClose} />
        </div>
      </I18nProvider>,
    );
    const trigger = screen.getByRole('button', { name: 'Open dialog' });
    trigger.focus();
    await user.click(trigger);
    const dialog = await screen.findByRole('dialog', { name: 'Revoke device?' });
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(dialog).toHaveAccessibleDescription('This cannot be undone.');
    expect(document.getElementById('root')).toHaveAttribute('inert');
    const cancel = within(dialog).getByRole('button', { name: 'Cancel' });
    await waitFor(() => expect(cancel).toHaveFocus());
    // Tab cycles through focusable controls inside the dialog only
    // (Cancel → Confirm → header Close → input → last action → Cancel).
    await user.tab();
    expect(within(dialog).getByRole('button', { name: 'Confirm' })).toHaveFocus();
    await user.tab();
    expect(within(dialog).getByRole('button', { name: 'Close' })).toHaveFocus();
    await user.tab();
    expect(within(dialog).getByRole('textbox', { name: 'Type name' })).toHaveFocus();
    await user.tab();
    expect(within(dialog).getByRole('button', { name: 'Last action' })).toHaveFocus();
    await user.tab();
    expect(cancel).toHaveFocus();
    await user.tab({ shift: true });
    expect(within(dialog).getByRole('button', { name: 'Last action' })).toHaveFocus();
    await user.keyboard('{Escape}');
    expect(onClose).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(document.getElementById('root')).not.toHaveAttribute('inert');
    expect(trigger).toHaveFocus();
  });
});

describe('RateChart (06 §8.8, 07 §3.3)', () => {
  const point = (i: number, up: number | null, down: number | null): TrafficPoint => ({
    at: new Date(Date.parse('2026-02-01T10:00:00Z') + i * 60_000).toISOString(),
    epochMs: Date.parse('2026-02-01T10:00:00Z') + i * 60_000,
    uploadBps: up,
    downloadBps: down,
    gap: up === null && down === null,
  });
  const points: TrafficPoint[] = [
    point(0, 100, 200),
    point(1, 150, 300),
    { at: null, epochMs: null, uploadBps: null, downloadBps: null, gap: true },
    point(3, 0, 0),
    point(4, 50, 400),
  ];

  it('breaks lines at gaps (never plots them as zero) and exposes a data table with No sample rows', async () => {
    const user = userEvent.setup();
    wrap(<RateChart points={points} range="5m" height={240} />);
    const slider = screen.getByRole('slider', { name: /Traffic rate chart/ });
    expect(slider).toHaveAccessibleName(/Download peak 400 B\/s/);
    const lines = document.querySelectorAll('path.rc__line--download');
    expect(lines).toHaveLength(1);
    const d = lines[0].getAttribute('d') ?? '';
    // Two separate segments: points 0–1 and points 3–4 (the null gap breaks the path).
    expect(d.match(/M/g)).toHaveLength(2);
    // Zero sample (0,0) is drawn, not treated as a gap.
    expect(d).toContain('L');
    const down = document.querySelectorAll('path.rc__area--download');
    expect((down[0].getAttribute('d') ?? '').match(/M/g)).toHaveLength(2);

    // Keyboard slider moves across points including the gap.
    slider.focus();
    await user.keyboard('{ArrowRight}');
    expect(slider).toHaveAttribute('aria-valuetext', expect.stringContaining('Download 200 B/s'));
    await user.keyboard('{ArrowRight}');
    await user.keyboard('{ArrowRight}');
    expect(slider).toHaveAttribute('aria-valuetext', expect.stringContaining('No sample'));

    await user.click(screen.getByRole('button', { name: 'Show data table' }));
    const table = screen.getByRole('table');
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(1 + points.length);
    expect(within(rows[3]).getAllByText('No sample').length).toBeGreaterThanOrEqual(2);
    expect(within(rows[4]).getAllByText('0 B/s').length).toBe(2);
    await user.click(screen.getByRole('button', { name: 'Hide data table' }));
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });
});

describe('ErrorState', () => {
  it('maps 404 to neutral unavailable copy and never renders server detail', () => {
    const error = new ApiError({ status: 404, code: 'not_found', detail: 'device studio-laptop was revoked', requestId: 'req_5' });
    wrap(<ErrorState error={error} />);
    expect(screen.getByRole('alert')).toHaveTextContent("This resource isn't available. It may have been removed, or it doesn't exist.");
    expect(screen.queryByText(/studio-laptop/)).not.toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('not_found · 404 · req=req_5');
  });
});
