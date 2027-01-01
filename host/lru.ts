// Least-recently-used cache bounded by entry count and total size.

export class Lru<V> {
  private entries = new Map<string, { value: V; size: number }>();
  private total = 0;
  readonly maxEntries: number;
  readonly maxSize: number;
  constructor(maxEntries: number, maxSize = Infinity) {
    this.maxEntries = maxEntries;
    this.maxSize = maxSize;
  }
  /** number of entries */
  get length(): number { return this.entries.size; }
  /** sum of the entries' sizes */
  get size(): number { return this.total; }
  /** look up `key` and make it the most recently used entry */
  get(key: string): V | undefined {
    const e = this.entries.get(key);
    if (!e) return undefined;
    // a Map iterates in insertion order, so the first entry is always the least recently used
    this.entries.delete(key);
    this.entries.set(key, e);
    return e.value;
  }
  /** add an entry, first dropping the least recently used ones until it fits */
  set(key: string, value: V, size = 0) {
    this.delete(key);
    while (this.entries.size && (this.entries.size >= this.maxEntries || this.total + size > this.maxSize)) {
      this.delete(this.entries.keys().next().value!);
    }
    this.entries.set(key, { value, size });
    this.total += size;
  }
  delete(key: string): boolean {
    const e = this.entries.get(key);
    if (!e) return false;
    this.total -= e.size;
    return this.entries.delete(key);
  }
}
