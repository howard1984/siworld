import {contentRecords,contentBytes,contentBackup,mergeContent} from '../sdk/content-storage.js';
import {hex,unhex} from '../sdk/online-storage.js';
import {autoLockMinutes,DEFAULT_AUTO_LOCK_MINUTES,normalizeAutoLockMinutes} from '../sdk/storage.js';
const $=s=>document.querySelector(s),pending=new Map();let sequence=0,worker,ready=false,opened=false,recovery,snapshot,meta,idleTimer,lockMinutes=DEFAULT_AUTO_LOCK_MINUTES,lockDeadline=0;
function status(text,error=false){$('#cloud-status').textContent=text;$('#cloud-status').classList.toggle('error',error);}
function start(){worker=new Worker(new URL('../sdk/cloud-worker.js',import.meta.url),{type:'module'});worker.onmessage=({data})=>{if(data.ready){ready=true;return;}const p=pending.get(data.id);if(!p)return;pending.delete(data.id);data.error?p.reject(new Error(data.error)):p.resolve(data.result);};worker.onerror=()=>lock();}
function call(action,...args){if(!ready)throw new Error('Independent Vault core is loading.');return new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});worker.postMessage({id,action,args});args.fill(null);});}
function lock(){clearTimeout(idleTimer);lockDeadline=0;worker?.terminate();ready=opened=false;for(const p of pending.values())p.reject(new Error('Vault session closed.'));pending.clear();$('#cloud-password').value='';recovery=snapshot=meta=null;$('#cloud-actions').hidden=true;start();status('Independent Vault locked. No background synchronization runs.');}
function download(name,bytes,type='application/octet-stream'){const url=URL.createObjectURL(new Blob([bytes],{type}));const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
async function fileBytes(file,max){if(!file||file.size>max)throw new Error('Select a bounded encrypted Vault recovery file.');return new Uint8Array(await file.arrayBuffer());}
function context(record){const bytes=new Uint8Array(4196);bytes.set(unhex(record.network));new DataView(bytes.buffer).setUint32(32,record.account,true);bytes.set(contentBytes(record),36);return hex(bytes);}
function fromContext(value){const bytes=unhex(value);if(bytes.length!==4196)throw new Error('Invalid encrypted snapshot package.');return contentBackup(hex(bytes.slice(0,32)),new DataView(bytes.buffer,bytes.byteOffset).getUint32(32,true),bytes.slice(36));}
function accept(result){opened=true;activity();$('#cloud-actions').hidden=false;if(result.recovery)recovery=result.recovery;if(result.snapshot){snapshot=result.snapshot;meta=result.meta;}$('#cloud-revision').textContent=`Independent account · revision ${result.info.revision}`;}
let busy=false;
async function operation(fn){if(busy)return;busy=true;for(const b of $('#cloud-panel').querySelectorAll('button'))b.disabled=true;let password=$('#cloud-password').value;$('#cloud-password').value='';try{await fn(password);}catch(error){status(error.message,true);}finally{password='';busy=false;for(const b of $('#cloud-panel').querySelectorAll('button'))b.disabled=false;}}
$('#cloud-create').addEventListener('click',()=>operation(async password=>{if(!$('#cloud-warning').checked)throw new Error('Confirm the separate recovery requirements first.');const result=await call('create',password);recovery=result.recovery;opened=false;activity();$('#cloud-actions').hidden=true;status('Export the encrypted recovery file, then reopen that file with the same sync passphrase before enrollment.');download('siworld-independent-vault-recovery.bin',recovery);}));
$('#cloud-verify').addEventListener('click',()=>operation(async password=>{const bytes=await fileBytes($('#cloud-recovery-file').files[0],256);await call('verify-backup',bytes,password);await call('enroll');opened=true;activity();$('#cloud-actions').hidden=false;status('Recovery file verified and independent account enrolled. Sync passphrase stays unlocked in memory until this session locks; no snapshot has been uploaded.');}));
$('#cloud-restore').addEventListener('click',()=>operation(async password=>{const bytes=await fileBytes($('#cloud-recovery-file').files[0],256);const result=await call('restore',bytes,password);recovery=bytes;accept(result);status('Independent account restored locally. Sync passphrase stays unlocked in memory until this session locks. Download explicitly to check remote ciphertext.');}));
$('#cloud-upload').addEventListener('click',()=>operation(async password=>{if(!opened)throw new Error('Restore or verify the independent Vault account.');const rows=await contentRecords();const result=await call('upload',rows.map(r=>context(r.backup)),password);accept(result);status('A fixed 512 KiB encrypted snapshot was durably acknowledged. Export the updated recovery file and offline snapshot.');document.dispatchEvent(new Event('vault-content-saved'));}));
$('#cloud-download').addEventListener('click',()=>operation(async password=>{if(!opened)throw new Error('Restore the independent Vault account first.');const result=await call('download',password);const rows=result.packages.map(fromContext);await mergeContent(rows);accept(result);document.dispatchEvent(new Event('vault-collection-changed'));status('Signature and encryption verified; packages merged atomically. Original per-package passphrases are still required.');}));
$('#cloud-export-recovery').addEventListener('click',()=>{if(recovery)download('siworld-independent-vault-recovery.bin',recovery);});
$('#cloud-export-snapshot').addEventListener('click',()=>{if(snapshot&&meta)download('siworld-independent-vault-snapshot.json',JSON.stringify({format:'siworld-independent-vault-snapshot',version:1,...meta,body_hex:hex(snapshot)}),'application/json');});
$('#cloud-lock').addEventListener('click',lock);$('#lock').addEventListener('click',lock);
const autoLockSelect=$('#auto-lock');
if(autoLockSelect){
  autoLockSelect.value=String(lockMinutes);
  autoLockSelect.addEventListener('change',()=>{
    lockMinutes=normalizeAutoLockMinutes(autoLockSelect.value);
    autoLockSelect.value=String(lockMinutes);
    autoLockMinutes(lockMinutes);
    document.dispatchEvent(new CustomEvent('auto-lock-change',{detail:{minutes:lockMinutes}}));
    if(opened||recovery)activity();
  });
}
autoLockMinutes().then(minutes=>{
  lockMinutes=minutes;
  if(autoLockSelect)autoLockSelect.value=String(lockMinutes);
  document.dispatchEvent(new CustomEvent('auto-lock-change',{detail:{minutes:lockMinutes}}));
  if(opened||recovery)activity();
});
document.addEventListener('visibilitychange',()=>{
  if(document.hidden){if(lockMinutes===0&&(opened||recovery))lock();}
  else if((opened||recovery)&&lockDeadline>0){scheduleAutoLock(lockDeadline-Date.now());}
});
window.addEventListener('pagehide',()=>{worker?.terminate();});
start();

$('#cloud-offline').addEventListener('click',()=>operation(async password=>{if(!opened)throw new Error('Restore your separate Vault recovery file first.');const file=$('#cloud-snapshot-file').files[0];if(!file||file.size>1100000)throw new Error('Select the bounded encrypted offline snapshot.');const data=JSON.parse(await file.text());if(data.format!=='siworld-independent-vault-snapshot'||data.version!==1||typeof data.body_hex!=='string'||data.body_hex.length!==1048576)throw new Error('Invalid offline Vault snapshot.');const {revision,previous,digest,signature}=data;const result=await call('open-offline',unhex(data.body_hex),password,{revision,previous,digest,signature});await mergeContent(result.packages.map(fromContext));accept(result);document.dispatchEvent(new Event('vault-collection-changed'));status('Offline snapshot verified and merged without a network request. Original package passphrases are still required.');}));

function autoLockDelayMs(){return (lockMinutes>0?lockMinutes:5)*60000;}
function scheduleAutoLock(remainingMs=autoLockDelayMs()){clearTimeout(idleTimer);if(!(opened||recovery)){lockDeadline=0;return;}if(remainingMs<=0){lock();return;}idleTimer=setTimeout(lock,remainingMs);}
function activity(){if(opened||recovery){const delay=autoLockDelayMs();lockDeadline=Date.now()+delay;scheduleAutoLock(delay);}}
for(const event of ['pointerdown','keydown'])document.addEventListener(event,activity,{passive:true});
