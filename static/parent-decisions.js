/* Existing authorized form actions remain the sole decision authority. */
(() => {
 document.addEventListener('click',async event=>{
  const install=event.target.closest('[data-app-install]');
  if(install){const checkbox=install.form.elements.selected;checkbox.checked=true;checkbox.dispatchEvent(new Event('change',{bubbles:true}));return;}
  const button=event.target.closest('[data-network-mode]');
  if(!button)return;
  const row=button.closest('[data-app-row]'),message=row.querySelector('[data-app-preview]');
  const buttons=row.querySelectorAll('[data-network-mode]');
  buttons.forEach(b=>b.disabled=true);
  try{
   const response=await fetch(button.dataset.networkUrl,{method:'POST',credentials:'same-origin',body:new URLSearchParams({package:button.dataset.package,mode:button.dataset.networkMode,minutes:'0',scope:''})});
   if(!response.ok||new URL(response.url).pathname!==button.dataset.networkUrl)throw Error();
   message.textContent=(button.dataset.networkMode==='allow'?'Internet allowed':'Internet blocked')+' in policy · waiting for device';
  }catch{message.textContent='Could not confirm internet rule. Try again.';}
  finally{buttons.forEach(b=>b.disabled=false);}
 });
 document.querySelectorAll('[data-request-time]').forEach(el => {
  const date = new Date(el.textContent.replace(' UTC','Z').replace(' ','T'));
  if(!isNaN(date)) { el.title=date.toLocaleString(); el.textContent=date.toLocaleString([], {month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}); }
 });
 document.addEventListener('submit',async event => {
  const form=event.target.closest('[data-request-decision]');
  if(!form || !event.submitter) return;
  event.preventDefault();
  if(form.dataset.saving) return;
  const card=form.closest('[data-request-card]'), message=card.querySelector('[role=status]');
  const body=new URLSearchParams(new FormData(form));
  body.set(event.submitter.name,event.submitter.value);
  const approved=event.submitter.value!=='deny',source=body.get('installation_source');
  form.dataset.saving='true'; form.querySelectorAll('button').forEach(b=>b.disabled=true);
  message.hidden=false; message.textContent=approved?'Approving…':'Declining…';
  try {
   const reply=await fetch(form.action,{method:'POST',body,credentials:'same-origin'});
   if(!reply.ok || new URL(reply.url).pathname!=='/apps/requests') throw Error();
   form.hidden=true;
   message.textContent=!approved?'Declined':source==='google_play'?'Approved · complete installation through Google Play.':'Approved · waiting for device. Installation is not confirmed yet.';
   card.dataset.decided='true';
   const count=document.querySelector('[data-request-count]');
   if(count) count.textContent=document.querySelectorAll('[data-request-card]:not([data-decided])').length;
  } catch {
   delete form.dataset.saving; form.querySelectorAll('button').forEach(b=>b.disabled=false);
   message.textContent='Could not confirm your decision. Try again.';
  }
 });
})();
