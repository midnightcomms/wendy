const form=document.getElementById('login-form');
const status=document.getElementById('login-error');
function safeNext(raw){try{const url=new URL(raw,location.origin);return raw.startsWith('/')&&!raw.startsWith('//')&&!raw.includes('\\')&&url.origin===location.origin?url.pathname+url.search+url.hash:'/'}catch{return '/'}}
form.addEventListener('submit',async event=>{
  event.preventDefault();
  const button=form.querySelector('button');button.disabled=true;button.textContent='Unlocking reports…';status.textContent='';
  try{
    const response=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:form.username.value,password:form.password.value})});
    const result=await response.json();
    if(!response.ok)throw Error(result.error||'Sign in failed');
    const next=new URLSearchParams(location.search).get('next')||'/';
    const destination=safeNext(next);
    location.replace(result.setup_required?'/setup?next='+encodeURIComponent(destination):destination);
  }catch(error){status.textContent=error.message;button.disabled=false;button.textContent='Sign in'}
});
