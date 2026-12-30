const fs=require('fs');
const s=fs.readFileSync('server2.js','utf8');
console.log((s.match(/getDomains/g)||[]).length);
