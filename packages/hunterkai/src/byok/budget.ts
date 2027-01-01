/**
 * Budget enforcement by reservation.
 *
 * Before a call is sent it reserves its worst-case cost. It is sent only if what was spent plus
 * what is reserved stays within the budget. When the call ends, its reservation settles to the
 * billed cost, is released (the provider rejected the call before any work), or is kept in full
 * (the call may have been billed but no usage came back). Spend therefore stays within the
 * budget, even with several calls in flight, unless a provider bills more than a call's worst case
 * (`overrunMicros`).
 *
 * @module
 */

/** A reservation held by one call. Settle it exactly once. */
export interface Reservation {
  readonly id: number;
  readonly micros: number;
}

/** A dollar budget in micro-dollars. */
export class Budget {
  private spent = 0;
  private reserved = 0;
  private nextId = 1;
  private overrun = 0;
  private readonly open = new Map<number, number>();

  /** `limitMicros`: the budget in micro-dollars. */
  constructor(readonly limitMicros: number) {
    if (!Number.isSafeInteger(limitMicros) || limitMicros < 0) {
      throw new RangeError('a budget must be a non-negative whole number of micro-dollars');
    }
  }

  /** Booked spend in micro-dollars. */
  get spentMicros(): number {
    return this.spent;
  }

  /** Reserved by calls in flight. */
  get reservedMicros(): number {
    return this.reserved;
  }

  /** What is left for new reservations. */
  get availableMicros(): number {
    return Math.max(0, this.limitMicros - this.spent - this.reserved);
  }

  /** Billed cost above a call's reservation (only if a provider billed more than its worst case). */
  get overrunMicros(): number {
    return this.overrun;
  }

  /** Reserve `micros` for a call, or `undefined` when it does not fit in the budget. */
  reserve(micros: number): Reservation | undefined {
    if (!Number.isSafeInteger(micros) || micros < 0) return undefined;
    if (this.spent + this.reserved + micros > this.limitMicros) return undefined;
    const id = this.nextId++;
    this.open.set(id, micros);
    this.reserved += micros;
    return { id, micros };
  }

  /**
   * Settle a reservation at the billed cost. A cost above the reservation is still booked (spend
   * is reported honestly) and counted as an overrun.
   */
  settle(reservation: Reservation, billedMicros: number): void {
    const held = this.take(reservation);
    const billed = Math.max(0, Math.ceil(billedMicros));
    this.spent += billed;
    if (billed > held) this.overrun += billed - held;
  }

  /** Keep the whole reservation as spent: the call may have been billed without usage. */
  keep(reservation: Reservation): void {
    this.spent += this.take(reservation);
  }

  /** Release the reservation: the call was not billed. */
  release(reservation: Reservation): void {
    this.take(reservation);
  }

  private take(reservation: Reservation): number {
    const held = this.open.get(reservation.id);
    if (held === undefined) throw new Error(`reservation ${reservation.id} was already settled`);
    this.open.delete(reservation.id);
    this.reserved -= held;
    return held;
  }
}
