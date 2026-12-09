/* Authentication/workspace gate for the existing Developer Beta interface. */
(function () {
  const app = document.querySelector('#app');
  const nativeFetch = window.fetch.bind(window);
  let csrf = '';
  let workspaces = [];
  let currentWorkspace = '';
  let currentRole = '';
  let release;
  const ready = new Promise(resolve => { release = resolve; });
  window.watchtowerReady = ready;
  window.watchtowerWorkspace = () => currentWorkspace;
  window.watchtowerRole = () => currentRole;
  window.watchtowerCsrf = () => csrf;
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const json = (method, body) => ({method, headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  const safeFetch = async (path, options) => {
    const response = await nativeFetch(path, Object.assign({credentials:'same-origin'}, options || {}));
    return response;
  };
  function authView(title, lead, body) {
    const workspaceControl = document.querySelector('#wt-workspace-control');
    const logoutControl = document.querySelector('#wt-logout');
    if (workspaceControl) workspaceControl.style.display = 'none';
    if (logoutControl) logoutControl.style.display = 'none';
    app.innerHTML = `<section class="runtime" style="max-width:560px;margin:0 auto"><p class="kicker">WATCHTOWER DEVELOPER BETA</p><h1 style="font-size:32px">${esc(title)}</h1><p class="notice">${esc(lead)}</p>${body}<p class="notice" id="auth-message" role="status"></p></section>`;
  }
  function publicLanding() {
    document.querySelector('nav').style.display = 'none';
    document.querySelector('#new-agent').style.display = 'none';
    authView('Autonomy with clear boundaries.', 'Watchtower authorizes AI agent actions against the current task, then records what actually happened.',
      '<section class="authority"><div><h3>ALLOW</h3><p>Task-scoped actions run through the controlled runtime.</p></div><div><h3>REVIEW</h3><p>Actions pause for an authorized human decision.</p></div><div><h3>BLOCK</h3><p>Actions outside current authority do not execute.</p></div></section><p class="notice">Workspaces keep agents, policies and audit history private. Developer Beta access is invitation based.</p><button id="wt-signin">Sign in</button>');
    document.querySelector('#wt-signin').onclick = signIn;
  }
  function message(value) { const node = document.querySelector('#auth-message'); if (node) node.textContent = value; }
  function signIn() {
    document.querySelector('nav').style.display = 'none';
    document.querySelector('#new-agent').style.display = 'none';
    authView('Sign in to Watchtower', 'Your workspace, agents and authorization history are protected by your account.',
      '<form id="wt-login"><label>Email<input name="email" type="email" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button>Sign in</button></form><button id="wt-forgot" class="secondary">Forgot password?</button>');
    document.querySelector('#wt-login').onsubmit = async event => {
      event.preventDefault();
      const values = Object.fromEntries(new FormData(event.currentTarget));
      const result = await safeFetch('/api/v1/auth/login', json('POST', values));
      if (!result.ok) { message('Sign in failed. Check your details or verify your email.'); return; }
      await establish();
    };
    document.querySelector('#wt-forgot').onclick = forgotPassword;
  }
  function forgotPassword() {
    authView('Reset your password', 'We will email a one-time reset link if the account is active.',
      '<form id="wt-forgot-form"><label>Email<input name="email" type="email" autocomplete="email" required></label><button>Send reset link</button></form><button id="wt-back" class="secondary">Back to sign in</button>');
    document.querySelector('#wt-forgot-form').onsubmit = async event => {
      event.preventDefault();
      const result = await safeFetch('/api/v1/auth/password/forgot', json('POST', Object.fromEntries(new FormData(event.currentTarget))));
      message(result.ok ? 'If an active account matches, reset instructions have been sent.' : 'Password reset is temporarily unavailable.');
    };
    document.querySelector('#wt-back').onclick = signIn;
  }
  function inviteRegistration(token) {
    document.querySelector('nav').style.display = 'none';
    document.querySelector('#new-agent').style.display = 'none';
    authView('Accept your workspace invitation', 'Create your account with the invited email address. Email verification is required before access is granted.',
      '<form id="wt-register"><label>Invited email<input name="email" type="email" autocomplete="email" required></label><label>Password<input name="password" type="password" autocomplete="new-password" minlength="12" required></label><button>Create account</button></form>');
    document.querySelector('#wt-register').onsubmit = async event => {
      event.preventDefault();
      const data = Object.fromEntries(new FormData(event.currentTarget)); data.invitation_token = token;
      const result = await safeFetch('/api/v1/auth/register', json('POST', data));
      message(result.ok ? 'Check your email for the verification link.' : 'The invitation is invalid, expired, or does not match that email.');
    };
  }
  async function verifyEmail(token) {
    const result = await safeFetch('/api/v1/auth/verify-email', json('POST', {token}));
    if (result.ok) { history.replaceState(null, '', location.pathname + location.search); await establish(); }
    else { authView('Email verification failed', 'This verification link may be expired or already used.', '<button id="wt-signin">Return to sign in</button>'); document.querySelector('#wt-signin').onclick = signIn; }
  }
  function resetPassword(token) {
    document.querySelector('nav').style.display = 'none';
    document.querySelector('#new-agent').style.display = 'none';
    authView('Choose a new password', 'Reset links are one-time and expire after 24 hours.',
      '<form id="wt-reset"><label>New password<input name="password" type="password" autocomplete="new-password" minlength="12" required></label><button>Update password</button></form>');
    document.querySelector('#wt-reset').onsubmit = async event => {
      event.preventDefault();
      const password = new FormData(event.currentTarget).get('password');
      const result = await safeFetch('/api/v1/auth/password/reset', json('POST', {token, password}));
      if (result.ok) { history.replaceState(null, '', location.pathname + location.search); message('Password updated. Sign in with your new password.'); signIn(); message('Password updated. Sign in with your new password.'); }
      else message('This reset link is invalid, expired, or already used.');
    };
  }
  function workspacePicker() {
    currentRole = (workspaces.find(workspace => workspace.id === currentWorkspace) || {}).role || '';
    document.querySelector('nav').style.display = 'flex';
    document.querySelector('#new-agent').style.display = '';
    let holder = document.querySelector('#wt-workspace-control');
    if (!holder) { holder = document.createElement('div'); holder.id = 'wt-workspace-control'; holder.style.cssText = 'display:flex;align-items:center;gap:8px'; document.querySelector('header').insertBefore(holder, document.querySelector('nav')); }
    holder.style.display = 'flex';
    holder.innerHTML = `<select id="wt-workspace" aria-label="Workspace" style="border:1px solid #e5e5e2;background:#fff;padding:8px;border-radius:4px;max-width:160px">${workspaces.map(w => `<option value="${esc(w.id)}" ${w.id === currentWorkspace ? 'selected' : ''}>${esc(w.name)}</option>`).join('')}<option value="__members">Workspace members…</option><option value="__new_workspace">+ New workspace</option></select>`;
    holder.querySelector('select').onchange = event => { if (event.target.value === '__new_workspace') { createWorkspace(); return; } if (event.target.value === '__members') { window.watchtowerOpenMembers(); event.target.value = currentWorkspace; return; } currentWorkspace = event.target.value; currentRole = (workspaces.find(workspace => workspace.id === currentWorkspace) || {}).role || ''; localStorage.setItem('watchtower-workspace', currentWorkspace); document.querySelector('nav button[data-page="overview"]').click(); };
    let logout = document.querySelector('#wt-logout');
    if (!logout) { logout = document.createElement('button'); logout.id = 'wt-logout'; logout.className = 'secondary'; logout.textContent = 'Sign out'; document.querySelector('header').appendChild(logout); }
    logout.style.display = '';
    logout.onclick = async () => { await safeFetch('/api/v1/auth/logout', {method:'POST', headers:{'X-CSRF-Token':csrf}}); localStorage.removeItem('watchtower-workspace'); location.reload(); };
  }
  function createWorkspace() {
    document.querySelector('nav').style.display = 'none';
    document.querySelector('#new-agent').style.display = 'none';
    authView('Create a workspace', 'A workspace keeps its members, agents, tasks, policies and audit history isolated.',
      '<form id="wt-workspace-form"><label>Workspace name<input name="name" maxlength="120" required></label><button>Create workspace</button></form>');
    document.querySelector('#wt-workspace-form').onsubmit = async event => {
      event.preventDefault();
      const result = await safeFetch('/api/v1/workspaces', Object.assign(json('POST', Object.fromEntries(new FormData(event.currentTarget))), {headers:{'Content-Type':'application/json','X-CSRF-Token':csrf}}));
      if (!result.ok) { message('Workspace could not be created. Please try again.'); return; }
      currentWorkspace = (await result.json()).id;
      await loadWorkspaceState();
      document.querySelector('nav button[data-page="overview"]').click();
    };
  }
  async function loadWorkspaceState() {
    const response = await safeFetch('/api/v1/workspaces');
    if (!response.ok) { signIn(); return; }
    workspaces = await response.json();
    const saved = localStorage.getItem('watchtower-workspace');
    currentWorkspace = workspaces.some(w => w.id === currentWorkspace) ? currentWorkspace :
      (workspaces.some(w => w.id === saved) ? saved : workspaces.length === 1 ? workspaces[0].id : '');
    if (!workspaces.length) { createWorkspace(); return; }
    if (!currentWorkspace) {
      document.querySelector('nav').style.display = 'none';
      document.querySelector('#new-agent').style.display = 'none';
      authView('Choose a workspace', 'Select the workspace you want to open.', `<label>Workspace<select id="wt-workspace-choice">${workspaces.map(w => `<option value="${esc(w.id)}">${esc(w.name)}</option>`).join('')}</select></label><button id="wt-open-workspace">Open workspace</button>`);
      document.querySelector('#wt-open-workspace').onclick = () => { currentWorkspace = document.querySelector('#wt-workspace-choice').value; localStorage.setItem('watchtower-workspace', currentWorkspace); workspacePicker(); release(); };
      return;
    }
    localStorage.setItem('watchtower-workspace', currentWorkspace);
    workspacePicker();
    release();
  }
  async function establish() {
    const me = await safeFetch('/api/v1/auth/me');
    if (!me.ok) { signIn(); return; }
    const csrfResponse = await safeFetch('/api/v1/auth/csrf');
    if (!csrfResponse.ok) { signIn(); return; }
    csrf = (await csrfResponse.json()).csrf_token;
    await loadWorkspaceState();
  }
  window.fetch = async function (input, options) {
    const url = typeof input === 'string' ? input : input.url;
    if (!url.startsWith('/api/')) return nativeFetch(input, options);
    if (url.startsWith('/api/v1/auth/') || url.startsWith('/api/v1/invitations/') || url === '/api/early-access' || url === '/api/scenarios') return nativeFetch(input, Object.assign({credentials:'same-origin'}, options || {}));
    await ready;
    const next = Object.assign({}, options || {});
    const headers = new Headers(next.headers || (input instanceof Request ? input.headers : undefined));
    headers.set('X-Watchtower-Workspace', currentWorkspace);
    const method = (next.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
    if (!['GET','HEAD','OPTIONS'].includes(method)) headers.set('X-CSRF-Token', csrf);
    next.headers = headers; next.credentials = 'same-origin';
    return nativeFetch(input, next);
  };
  (async function start() {
    const hash = location.hash.slice(1);
    const [route, query = ''] = hash.split('?');
    const token = new URLSearchParams(query).get('token');
    if (route === 'invite' && token) { inviteRegistration(token); return; }
    if (route === 'verify' && token) { await verifyEmail(token); return; }
    if (route === 'reset-password' && token) { resetPassword(token); return; }
    const response = await safeFetch('/api/v1/auth/me');
    if (response.ok) await establish(); else publicLanding();
  })();
})();
