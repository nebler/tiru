// A small terminal for guest output: UTF-8 decoding across writes, SGR colours, and the line-editing escapes the
// REPLs use (CR, BS, cursor left/right, erase to end of line). Enough for sqlite3, Lua and QuickJS's own REPL.
const COLORS = ["k", "r", "g", "y", "b", "m", "c", "w"];
const MAX_COL = 4096;
interface Cell { ch: string; cls: string }

export class Term {
  el: HTMLElement;
  private dec = new TextDecoder();
  private line: Cell[] = [];
  private col = 0;
  private cls = "";
  private cur: HTMLElement;
  private esc = "";
  private lines = 0;
  constructor(el: HTMLElement) {
    this.el = el; this.cur = document.createElement("div"); this.cur.className = "tl"; el.append(this.cur);
  }
  /** rows and columns that fit the element (what the guest gets from TIOCGWINSZ) */
  size() {
    const s = document.createElement("span"); s.textContent = "M".repeat(10); s.style.visibility = "hidden"; this.el.append(s);
    const w = s.getBoundingClientRect().width / 10; s.remove();
    const cs = getComputedStyle(this.el); const inner = this.el.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
    return { cols: Math.max(30, Math.min(160, Math.floor(inner / (w || 8)) - 1)), rows: Math.max(10, Math.floor(this.el.clientHeight / (parseFloat(cs.lineHeight) || 19))) };
  }
  clear() { this.el.textContent = ""; this.line = []; this.col = 0; this.lines = 0; this.cur = document.createElement("div"); this.cur.className = "tl"; this.el.append(this.cur); }
  /** Batch output from untrusted programs. Preserve line endings as text,
   * without interpreting terminal escapes or allocating cells for cursor jumps. */
  appendText(text: string, cls = "") {
    const span = document.createElement("span");
    span.textContent = text; span.className = cls;
    this.cur.append(span);
    this.el.scrollTop = this.el.scrollHeight;
  }
  /** write bytes or text; `cls` styles plain text written by the page (echoed input, notes) */
  write(data: Uint8Array | string, cls = "") {
    const s = typeof data === "string" ? data : this.dec.decode(data, { stream: true });
    const frag = document.createDocumentFragment();
    for (const ch of s) {
      if (this.esc) {
        this.esc += ch;
        if (this.esc.length === 2 && !"[]()*+#%".includes(ch)) { this.esc = ""; continue; }
        if (this.esc.length === 3 && "()*+#%".includes(this.esc[1])) { this.esc = ""; continue; }
        if (this.esc[1] === "]" && (ch === "\x07" || this.esc.endsWith("\x1b\\") || this.esc.length > 256)) { this.esc = ""; continue; }
        if (this.esc[1] === "[" && ((/[@-~]/.test(ch) && this.esc.length > 2) || this.esc.length > 32)) { this.csi(this.esc); this.esc = ""; }
        continue;
      }
      if (ch === "\x1b") { this.esc = ch; continue; }
      if (ch === "\n") { frag.append(this.render(true)); this.line = []; this.col = 0; continue; }
      if (ch === "\r") { this.col = 0; continue; }
      if (ch === "\b") { this.col = Math.max(0, this.col - 1); continue; }
      if (ch === "\x07" || ch < " " && ch !== "\t") continue;
      if (this.col < MAX_COL) { this.line[this.col] = { ch, cls: cls || this.cls }; this.col++; }
    }
    if (frag.childNodes.length) { this.el.insertBefore(frag, this.cur); this.trim(); }
    this.paint(this.cur, this.line);
    this.el.scrollTop = this.el.scrollHeight;
  }
  private csi(seq: string) {
    if (seq[1] !== "[") return;
    const fin = seq.at(-1)!, args = seq.slice(2, -1).split(";").map((x) => (x === "" ? NaN : +x));
    const n = Number.isNaN(args[0]) ? 1 : args[0];
    if (fin === "m") {
      for (const a of args.map((x) => (Number.isNaN(x) ? 0 : x))) {
        if (a === 0 || a === 39) this.cls = a === 0 ? "" : this.cls.replace(/ ?f-\w+/, "");
        else if (a === 1) { if (!/\bbold\b/.test(this.cls)) this.cls += " bold"; }
        else if (a >= 30 && a <= 37) this.cls = this.cls.replace(/ ?f-\w+/, "") + ` f-${COLORS[a - 30]}`;
        else if (a >= 90 && a <= 97) this.cls = this.cls.replace(/ ?f-\w+/, "") + ` f-${COLORS[a - 90]}`;
      }
      this.cls = this.cls.trim();
    } else if (fin === "D") this.col = Math.max(0, this.col - n);
    else if (fin === "C") this.col = Math.min(MAX_COL, this.col + n);
    else if (fin === "K" || fin === "J") {
      const mode = Number.isNaN(args[0]) ? 0 : args[0];
      if (mode === 2) { this.line = []; }
      else if (mode === 1) { for (let i = 0; i <= Math.min(this.col, this.line.length - 1); i++) this.line[i] = { ch: " ", cls: "" }; }
      else this.line.length = Math.min(this.line.length, this.col);
    } else if (fin === "G") this.col = Math.max(0, Math.min(MAX_COL, n - 1));
  }
  private render(done: boolean): HTMLElement { const d = document.createElement("div"); d.className = "tl"; this.paint(d, this.line, done); this.lines++; return d; }
  private paint(d: HTMLElement, cells: Cell[], done = false) {
    d.textContent = "";
    let run = "", rc: string | null = null;
    const push = () => { if (!run) return; if (rc) { const s = document.createElement("span"); s.className = rc; s.textContent = run; d.append(s); } else d.append(run); run = ""; };
    for (let i = 0; i < cells.length; i++) { const c = cells[i] ?? { ch: " ", cls: "" }; if (c.cls !== rc) { push(); rc = c.cls; } run += c.ch; }
    push();
    if (!done && !cells.length) d.append("");
  }
  private trim() { while (this.lines > 4000 && this.el.firstChild !== this.cur) { this.el.firstChild!.remove(); this.lines--; } }
}
