// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — per-action confirmation gate lifecycle (R4-07).
//
// Manages exactly one in-flight confirmation with an immutable identity, a
// settled flag, and SYMMETRIC listener cleanup: on settle it removes BOTH the
// approve and deny handlers (the old code used anonymous `{ once: true }`
// listeners, so the button NOT clicked leaked its handler across confirmations).
//
// DOM-agnostic: it takes abstract click targets + a display surface so the
// lifecycle (listener counts return to baseline; one click settles at most one
// action; disable/teardown cancels cleanly) is deterministically unit-testable.

export interface ClickTarget {
  addEventListener(type: "click", cb: () => void): void;
  removeEventListener(type: "click", cb: () => void): void;
}

export interface ConfirmSurface {
  /** Reveal the confirmation UI with the given human-readable summary. */
  show(summary: string): void;
  /** Hide the confirmation UI. */
  hide(): void;
}

interface Pending {
  readonly id: number;
  settled: boolean;
  readonly approve: () => void;
  readonly deny: () => void;
  readonly resolve: (approved: boolean) => void;
}

export class ConfirmationGate {
  private pending: Pending | null = null;
  private seq = 0;

  constructor(
    private readonly approveBtn: ClickTarget,
    private readonly denyBtn: ClickTarget,
    private readonly surface: ConfirmSurface
  ) {}

  get isPending(): boolean {
    return this.pending !== null;
  }

  /**
   * Request confirmation. A concurrent request while one is pending resolves
   * false immediately (one confirmation at a time — one click can never settle
   * two actions). Resolves true/false when the user (or cancel()) settles it.
   */
  confirm(summary: string): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      if (this.pending) {
        resolve(false);
        return;
      }
      const id = ++this.seq;
      const approve = (): void => this.settle(id, true);
      const deny = (): void => this.settle(id, false);
      const p: Pending = { id, settled: false, approve, deny, resolve };
      this.pending = p;
      this.surface.show(summary);
      this.approveBtn.addEventListener("click", approve);
      this.denyBtn.addEventListener("click", deny);
    });
  }

  /** Cancel the current confirmation via the deny path (disable/teardown). */
  cancel(): void {
    if (this.pending) this.settle(this.pending.id, false);
  }

  private settle(id: number, approved: boolean): void {
    const p = this.pending;
    // Idempotent + identity-guarded: only THIS confirmation, only once.
    if (!p || p.id !== id || p.settled) return;
    p.settled = true;
    // Symmetric cleanup: remove BOTH handlers regardless of which fired.
    this.approveBtn.removeEventListener("click", p.approve);
    this.denyBtn.removeEventListener("click", p.deny);
    this.surface.hide();
    this.pending = null;
    p.resolve(approved);
  }
}
