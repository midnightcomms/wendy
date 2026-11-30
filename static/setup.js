const form=document.getElementById('setup-form');
const status=document.getElementById('setup-error');
function safeNext(raw){try{const url=new URL(raw,location.origin);return raw.startsWith('/')&&!raw.startsWith('//')&&!raw.includes('\\')&&url.origin===location.origin?url.pathname+url.search+url.hash:'/'}catch{return '/'}}
form.addEventListener('submit',async event=>{
  event.preventDefault();
  const current=document.getElementById('current').value;
  const password=document.getElementById('replacement').value;
  if(password!==document.getElementById('confirmation').value){status.textContent='New passwords do not match.';return}
  const button=form.querySelector('button');button.disabled=true;button.textContent='Encrypting reports…';status.textContent='Existing archives may take a minute.';
  try{
    const response=await fetch('/api/auth/password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({current,password})});
    const result=await response.json();
    if(!response.ok)throw Error(result.error||'Could not secure reports');
    const next=new URLSearchParams(location.search).get('next')||'/';
    location.replace(safeNext(next));
  }catch(error){status.textContent=error.message;button.disabled=false;button.textContent='Secure reports'}
});
