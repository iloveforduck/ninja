const fs = require('fs');
const path = require('path');
const out = [];
function walk(dir) {
  try {
    const entries = fs.readdirSync(dir);
    for (const e of entries) {
      if (e === 'node_modules' || e === '.git') continue;
      const p = path.join(dir, e);
      try {
        const st = fs.statSync(p);
        if (st.isDirectory()) { walk(p); continue; }
        const ext = path.extname(p).toLowerCase();
        if (!['.js', '.json', '.txt', '.html', '.mjs', '.cjs'].includes(ext)) continue;
        try {
          const c = fs.readFileSync(p, 'utf8');
          if (/anime-ninja\.org|watch\.anime-ninja|ninjaotaku\./.test(c)) out.push(p);
        } catch {}
      } catch {}
    }
  } catch {}
}
walk('D:/eni/dropbox/AAA');
console.log(out.join('\n'));
