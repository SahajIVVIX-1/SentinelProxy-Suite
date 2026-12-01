/** Fixed-capacity FIFO: pushing past capacity overwrites the oldest item. O(1) push. */
export class RingBuffer<T> {
    readonly capacity: number;
    private items: (T | undefined)[];
    private start = 0;
    private count = 0;
    /** Items overwritten because the buffer was full. */
    evicted = 0;

    constructor(capacity: number) {
        if (!Number.isInteger(capacity) || capacity < 1)
            throw new RangeError("capacity must be a positive integer");
        this.capacity = capacity;
        this.items = new Array<T | undefined>(capacity);
    }

    get size(): number {
        return this.count;
    }

    push(...values: T[]): void {
        for (const value of values) {
            const index = (this.start + this.count) % this.capacity;
            this.items[index] = value;
            if (this.count < this.capacity) {
                this.count += 1;
            } else {
                this.start = (this.start + 1) % this.capacity;
                this.evicted += 1;
            }
        }
    }

    /** Oldest first. */
    toArray(): T[] {
        const out: T[] = new Array(this.count);
        for (let i = 0; i < this.count; i += 1) out[i] = this.items[(this.start + i) % this.capacity] as T;
        return out;
    }

    /** Newest first (what live tables show). */
    newestFirst(): T[] {
        return this.toArray().reverse();
    }

    clear(): void {
        this.items = new Array<T | undefined>(this.capacity);
        this.start = 0;
        this.count = 0;
        this.evicted = 0;
    }
}
