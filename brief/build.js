const fs=require('node:fs');
const {createHash}=require('node:crypto');
const read=name=>fs.readFileSync(__dirname+'/'+name,'utf8');
const code=read('model.js')+'\n'+read('app.js');
const hash=createHash('sha256').update(code).digest('base64');
const page=read('index.html').replace("script-src 'self'", "script-src 'sha256-"+hash+"'")
  .replace('<script src="model.js"></script><script src="app.js"></script>',()=>'<script>'+code+'</script>');
if(!page.includes('<script>'+code+'</script>')) throw Error('Bundle failed');
process.stdout.write(page);
