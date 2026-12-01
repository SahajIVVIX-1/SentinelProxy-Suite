import { describe, expect, it } from "vitest";
import { RingBuffer } from "./ring-buffer";

describe("RingBuffer", () => {
    it("keeps the newest items up to capacity", () => {
        const buf = new RingBuffer<number>(3);
        buf.push(1, 2);
        expect(buf.toArray()).toEqual([1, 2]);
        buf.push(3, 4, 5);
        expect(buf.size).toBe(3);
        expect(buf.toArray()).toEqual([3, 4, 5]);
        expect(buf.newestFirst()).toEqual([5, 4, 3]);
        expect(buf.evicted).toBe(2);
    });

    it("stays bounded under heavy load", () => {
        const buf = new RingBuffer<number>(2000);
        for (let i = 0; i < 10_000; i += 1) buf.push(i);
        expect(buf.size).toBe(2000);
        expect(buf.toArray()[0]).toBe(8000);
        expect(buf.evicted).toBe(8000);
    });

    it("clears and validates capacity", () => {
        const buf = new RingBuffer<string>(1);
        buf.push("a", "b");
        buf.clear();
        expect(buf.size).toBe(0);
        expect(buf.evicted).toBe(0);
        expect(() => new RingBuffer(0)).toThrow(RangeError);
    });
});
