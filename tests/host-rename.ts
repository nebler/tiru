// node tests/host-rename.ts
import assert from "node:assert/strict";
import { MemFs } from "../host/memfs.ts";

const fs = new MemFs({ "dir/a": "a", "dir/b": "bb", "dir/abc": "ccc" });
const a = fs.openSync("dir/a", 0), b = fs.openSync("dir/b", 0);
fs.renameSync("/dir/./a", "dir/b");
assert.equal(fs.statSync("dir/b").ino, fs.fstatSync(a).ino);
assert.equal(fs.fstatSync(b).size, 2);
assert.throws(() => fs.statSync("dir/a"), { code: "ENOENT" });
fs.symlinkSync("b", "dir/link");
fs.renameSync("dir/link", "dir/new");
assert.equal(fs.readlinkSync("dir/new"), "b");
fs.renameSync("dir", "moved");
assert.deepEqual(fs.readdirSync("moved"), ["abc", "b", "new"]);
assert.equal(fs.statSync("moved/new").ino, fs.fstatSync(a).ino);
assert.throws(() => fs.renameSync("absent", "moved/b"), { code: "ENOENT" });
