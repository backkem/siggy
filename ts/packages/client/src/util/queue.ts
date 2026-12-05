/**
 * A single-consumer async queue: producers push, one consumer iterates.
 *
 * @module
 */

/** Push-based async iterable. Iteration ends after {@link AsyncQueue.end}. */
export class AsyncQueue<T> implements AsyncIterable<T> {
  readonly #items: T[] = [];
  #waiter: ((r: IteratorResult<T>) => void) | undefined;
  #ended = false;

  /** Enqueues an item; ignored after `end()`. */
  push(item: T): void {
    if (this.#ended) return;
    const w = this.#waiter;
    if (w !== undefined) {
      this.#waiter = undefined;
      w({ value: item, done: false });
    } else {
      this.#items.push(item);
    }
  }

  /** Ends iteration once queued items are consumed. */
  end(): void {
    if (this.#ended) return;
    this.#ended = true;
    const w = this.#waiter;
    if (w !== undefined && this.#items.length === 0) {
      this.#waiter = undefined;
      w({ value: undefined, done: true });
    }
  }

  /** True after `end()`. */
  get ended(): boolean {
    return this.#ended;
  }

  /** The next item, or `done` after the end. */
  next(): Promise<IteratorResult<T>> {
    if (this.#items.length > 0) return Promise.resolve({ value: this.#items.shift() as T, done: false });
    if (this.#ended) return Promise.resolve({ value: undefined, done: true });
    return new Promise((resolve) => {
      this.#waiter = resolve;
    });
  }

  [Symbol.asyncIterator](): AsyncIterator<T> {
    return { next: () => this.next() };
  }
}
