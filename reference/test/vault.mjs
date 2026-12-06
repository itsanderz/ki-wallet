import * as K from "../core/ki-core.js";
import { execFileSync } from "node:child_process";
const py = (code) => execFileSync("python3", ["-c", `import sys,json;sys.path.insert(0,'/root/work/wallet');import kiwallet as k;k.load_words();${code}`]).toString().trim();
let bad = 0; const check = (n, c) => { if (!c) bad++; console.log((c ? "ok   " : "FAIL ") + n); };
const seed = K.newSeed();
check("phrase matches Python", py(`print(' '.join(k.phrase_of(bytes.fromhex('${K.hex(seed)}'))))`) === K.phraseOf(seed).join(" "));
check("phrase round trip", K.hex(K.seedOf(K.phraseOf(seed).join(" "))) === K.hex(seed));
const v = await K.seal(seed, "correct horse");
check("Python opens JS vault", py(`print(k.unseal(json.loads('${JSON.stringify(v)}'),'correct horse').hex())`) === K.hex(seed));
const pv = JSON.parse(py(`print(json.dumps(k.seal(bytes.fromhex('${K.hex(seed)}'),'pw123456')))`));
check("JS opens Python vault", K.hex(await K.unseal(pv, "pw123456")) === K.hex(seed));
try { await K.unseal(pv, "nope"); check("wrong password rejected", false); } catch (e) { check("wrong password rejected", e instanceof K.BadPassword); }
let t = performance.now(); K.addressOf(seed, 1, 21); console.log("address ms", Math.round(performance.now() - t));
t = performance.now(); await K.seal(seed, "x"); console.log("scrypt ms", Math.round(performance.now() - t));
process.exit(bad);
