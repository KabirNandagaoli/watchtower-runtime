/* Session-backed route and workspace context for the Watchtower app shell. */
(function () {
  'use strict';

  const state = { user: null, workspaces: [], workspaceId: '', role: '', csrf: '', busy: false };
  const publicShell = document.querySelector('#public-shell');
  const publicPage = document.querySelector('#public-page');
  const authPage = document.querySelector('#auth-page');
  const appShell = document.querySelector('#app-shell');
  let toastTimer;

  class ApiError extends Error {
    constructor(message, status = 0) { super(message); this.name = 'ApiError'; this.status = status; }
  }

  const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[char]));

  async function request(path, options = {}) {
    const url = path.startsWith('/api/') ? path : `/api/${path.replace(/^\/+/, '')}`;
    const method = (options.method || 'GET').toUpperCase();
    const headers = new Headers(options.headers || {});
    if (state.workspaceId && !url.startsWith('/api/v1/auth/') && !url.startsWith('/api/v1/invitations/')) {
      headers.set('X-Watchtower-Workspace', state.workspaceId);
    }
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && state.csrf) headers.set('X-CSRF-Token', state.csrf);
    let response;
    try {
      response = await fetch(url, { ...options, method, headers, credentials: 'same-origin' });
    } catch {
      throw new ApiError('Watchtower could not be reached. Check that the local server is running.');
    }
    const contentType = response.headers.get('content-type') || '';
    const body = contentType.includes('application/json') ? await response.json().catch(() => ({})) : null;
    if (!response.ok) {
      const detail = body && typeof body.detail === 'string' ? body.detail : `Request failed (${response.status}).`;
      throw new ApiError(detail, response.status);
    }
    return body;
  }

  function notify(message, kind = 'success') {
    const toast = document.querySelector('#toast');
    if (!toast) return;
    toast.textContent = message;
    toast.dataset.kind = kind;
    toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toast.hidden = true; }, 4400);
  }

  function setAuthMessage(message, kind = 'error') {
    const node = document.querySelector('#auth-message');
    if (node) { node.textContent = message; node.dataset.kind = kind; }
  }

  function showPublic() {
    appShell.hidden = true;
    authPage.hidden = true;
    publicPage.hidden = false;
    publicShell.hidden = false;
    document.body.classList.remove('app-mode');
  }

  function showAuth(title, description, formMarkup) {
    appShell.hidden = true;
    publicPage.hidden = true;
    publicShell.hidden = false;
    authPage.hidden = false;
    document.body.classList.remove('app-mode');
    authPage.innerHTML = `<section class="auth-card"><a class="auth-back" href="/">← Watchtower home</a><p class="eyebrow">WATCHTOWER DEVELOPER BETA</p><h1>${esc(title)}</h1><p class="muted">${esc(description)}</p>${formMarkup}<p id="auth-message" class="form-message" role="status" aria-live="polite"></p></section>`;
  }

  function workspaceOptions() {
    const select = document.querySelector('#wt-workspace');
    select.innerHTML = state.workspaces.map(workspace =>
      `<option value="${esc(workspace.id)}">${esc(workspace.name)}</option>`).join('');
    if (state.workspaceId) select.value = state.workspaceId;
    state.role = (state.workspaces.find(workspace => workspace.id === state.workspaceId) || {}).role || '';
    document.querySelector('#profile-name').textContent = state.user?.email?.split('@')[0] || 'Workspace user';
    document.querySelector('#profile-email').textContent = state.user?.email || '';
    document.querySelector('#profile-role').textContent = state.role ? `${state.role} · workspace` : 'Workspace member';
    document.querySelector('#profile-avatar').textContent = (state.user?.email || 'W').slice(0, 1).toUpperCase();
  }

  async function loadIdentity() {
    const me = await request('/api/v1/auth/me');
    const csrfResponse = await request('/api/v1/auth/csrf');
    const workspaces = await request('/api/v1/workspaces');
    state.user = me.user;
    state.csrf = csrfResponse.csrf_token;
    state.workspaces = workspaces;
    const saved = localStorage.getItem('watchtower-workspace');
    state.workspaceId = workspaces.some(item => item.id === state.workspaceId) ? state.workspaceId
      : workspaces.some(item => item.id === saved) ? saved : workspaces[0]?.id || '';
    if (!state.workspaceId) throw new ApiError('Your account is not a member of a workspace. Ask a workspace owner for an invitation.');
    localStorage.setItem('watchtower-workspace', state.workspaceId);
    workspaceOptions();
  }

  async function requireIdentity() {
    try {
      if (!state.user || !state.csrf || !state.workspaces.length) await loadIdentity();
      return true;
    } catch (error) {
      state.user = null; state.csrf = ''; state.workspaces = []; state.workspaceId = ''; state.role = '';
      history.replaceState(null, '', '/#/signin');
      showAuth('Sign in to Watchtower', 'Your workspace, agents, and authorization history are protected by your account.', loginForm());
      bindLogin();
      setAuthMessage(error.status === 401 ? 'Your session ended. Sign in to continue.' : error.message);
      return false;
    }
  }

  function loginForm() {
    return '<form id="wt-login" class="auth-form"><label>Email<input name="email" type="email" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button class="button button-primary button-large" type="submit">Sign in</button></form><a class="text-link" href="#/forgot">Forgot password?</a><p class="auth-footnote">Developer Beta accounts are invitation based.</p>';
  }

  function setFormBusy(form, busy, label) {
    const button = form.querySelector('button[type="submit"]');
    if (!button) return;
    if (busy) { button.dataset.originalLabel = button.textContent; button.disabled = true; button.textContent = label; }
    else { button.disabled = false; button.textContent = button.dataset.originalLabel || button.textContent; }
  }

  function bindLogin() {
    const form = document.querySelector('#wt-login');
    if (!form) return;
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (!form.reportValidity() || state.busy) return;
      state.busy = true; setFormBusy(form, true, 'Signing in…'); setAuthMessage('');
      try {
        const values = Object.fromEntries(new FormData(form));
        const result = await request('/api/v1/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(values) });
        state.user = result.user;
        await loadIdentity();
        const target = sessionStorage.getItem('watchtower-after-login') || '#/app/overview';
        sessionStorage.removeItem('watchtower-after-login');
        location.hash = target;
      } catch (error) {
        setAuthMessage(error.status === 429 ? 'Too many attempts. Wait a few minutes and try again.'
          : error.status === 503 ? 'Sign in is temporarily unavailable. Try again shortly.'
            : 'Sign in failed. Check your email and password, or verify your invitation.');
        setFormBusy(form, false);
      } finally { state.busy = false; }
    });
  }

  function showSignIn() {
    showAuth('Welcome back.', 'Sign in to open your private Watchtower workspace.', loginForm());
    bindLogin();
  }

  function showForgot() {
    showAuth('Reset your password.', 'We will send a one-time reset link if an active account matches.', '<form id="wt-forgot-form" class="auth-form"><label>Email<input name="email" type="email" autocomplete="email" required></label><button class="button button-primary button-large" type="submit">Send reset link</button></form><a class="text-link" href="#/signin">Back to sign in</a>');
    document.querySelector('#wt-forgot-form').addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget;
      if (!form.reportValidity()) return;
      setFormBusy(form, true, 'Sending…'); setAuthMessage('');
      try {
        await request('/api/v1/auth/password/forgot', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(Object.fromEntries(new FormData(form))) });
        setAuthMessage('If an active account matches, reset instructions have been sent.', 'success');
      } catch (error) { setAuthMessage(error.status === 503 ? 'Password recovery is not configured on this server.' : error.message); }
      finally { setFormBusy(form, false); }
    });
  }

  function showInvite(token) {
    showAuth('Accept your workspace invitation.', 'Create an account using the invited email address. Access is enabled only after email verification.', '<form id="wt-register" class="auth-form"><label>Invited email<input name="email" type="email" autocomplete="email" required></label><label>Password<input name="password" type="password" autocomplete="new-password" minlength="12" required></label><button class="button button-primary button-large" type="submit">Create account</button></form>');
    document.querySelector('#wt-register').addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget;
      if (!form.reportValidity()) return;
      setFormBusy(form, true, 'Submitting…'); setAuthMessage('');
      const data = Object.fromEntries(new FormData(form)); data.invitation_token = token;
      try {
        await request('/api/v1/auth/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
        setAuthMessage('Check your email for the verification link.', 'success');
      } catch (error) { setAuthMessage(error.status === 503 ? 'Email verification is not configured on this server.' : 'The invitation is invalid, expired, or does not match that email.'); }
      finally { setFormBusy(form, false); }
    });
  }

  async function verifyEmail(token) {
    showAuth('Verifying your email.', 'This one-time link can only be used once.', '<div class="loading-indicator" role="status">Checking verification link…</div>');
    try {
      const result = await request('/api/v1/auth/verify-email', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token }) });
      state.user = result.user; await loadIdentity(); history.replaceState(null, '', '/#/app/overview'); await route();
    } catch (error) { showAuth('Verification link unavailable.', 'The link may have expired or already been used. Contact your workspace owner for a new invitation.', '<a class="button button-primary" href="#/signin">Return to sign in</a>'); }
  }

  function showPasswordReset(token) {
    showAuth('Choose a new password.', 'Password reset links are one-time and expire after 24 hours.', '<form id="wt-reset" class="auth-form"><label>New password<input name="password" type="password" autocomplete="new-password" minlength="12" required></label><button class="button button-primary button-large" type="submit">Update password</button></form>');
    document.querySelector('#wt-reset').addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget;
      if (!form.reportValidity()) return;
      setFormBusy(form, true, 'Updating…');
      try {
        await request('/api/v1/auth/password/reset', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token, password: new FormData(form).get('password') }) });
        location.hash = '#/signin'; showSignIn(); setAuthMessage('Password updated. Sign in with your new password.', 'success');
      } catch { setAuthMessage('This reset link is invalid, expired, or already used.'); }
      finally { setFormBusy(form, false); }
    });
  }

  function renderWorkspaceSelect() {
    workspaceOptions();
    const select = document.querySelector('#wt-workspace');
    select.onchange = () => {
      state.workspaceId = select.value;
      state.role = (state.workspaces.find(item => item.id === state.workspaceId) || {}).role || '';
      localStorage.setItem('watchtower-workspace', state.workspaceId);
      workspaceOptions();
      window.dispatchEvent(new CustomEvent('watchtower:workspace-changed'));
    };
  }

  async function signOut() {
    const button = document.querySelector('#signout'); button.disabled = true;
    try {
      await request('/api/v1/auth/logout', { method: 'POST' });
      Object.assign(state, { user: null, workspaces: [], workspaceId: '', role: '', csrf: '' });
      localStorage.removeItem('watchtower-workspace');
      history.pushState(null, '', '/');
      showPublic();
    } catch (error) { notify(error.message || 'Could not sign out. Try again.', 'error'); }
    finally { button.disabled = false; }
  }

  async function route() {
    const hash = location.hash.slice(1);
    const [routePart, query = ''] = hash.split('?');
    const token = new URLSearchParams(query).get('token');
    if (routePart === 'invite' && token) { showInvite(token); return; }
    if (routePart === 'verify' && token) { await verifyEmail(token); return; }
    if (routePart === 'reset-password' && token) { showPasswordReset(token); return; }
    if (routePart === '/signin') { showSignIn(); return; }
    if (routePart === '/forgot') { showForgot(); return; }
    if (routePart.startsWith('/app/')) {
      if (!await requireIdentity()) return;
      publicShell.hidden = true; appShell.hidden = false; document.body.classList.add('app-mode');
      renderWorkspaceSelect();
      const page = routePart.slice('/app/'.length) || 'overview';
      window.watchtowerRender?.(page);
      return;
    }
    showPublic();
    if (routePart === 'home') window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  document.querySelector('#profile-trigger').addEventListener('click', () => {
    const menu = document.querySelector('#profile-menu');
    const opening = menu.hidden; menu.hidden = !opening;
    document.querySelector('#profile-trigger').setAttribute('aria-expanded', String(opening));
  });
  document.querySelector('#signout').addEventListener('click', signOut);
  document.querySelector('#wt-workspace').addEventListener('change', () => {});
  document.querySelector('#app-menu-toggle').addEventListener('click', () => {
    const sidebar = document.querySelector('#app-sidebar'); const opening = !sidebar.classList.contains('is-open');
    sidebar.classList.toggle('is-open', opening);
    document.querySelector('#app-backdrop').hidden = !opening;
    document.querySelector('#app-menu-toggle').setAttribute('aria-expanded', String(opening));
  });
  document.querySelector('#app-backdrop').addEventListener('click', () => {
    document.querySelector('#app-sidebar').classList.remove('is-open');
    document.querySelector('#app-backdrop').hidden = true;
    document.querySelector('#app-menu-toggle').setAttribute('aria-expanded', 'false');
  });
  document.querySelector('#public-menu-toggle').addEventListener('click', () => {
    const nav = document.querySelector('.marketing-nav'); const opening = !nav.classList.contains('is-open');
    nav.classList.toggle('is-open', opening);
    document.querySelector('#public-menu-toggle').setAttribute('aria-expanded', String(opening));
  });
  document.querySelector('#public-page').addEventListener('click', event => {
    if (event.target.closest('.marketing-nav a')) document.querySelector('.marketing-nav').classList.remove('is-open');
  });
  document.querySelectorAll('[data-close]').forEach(button => button.addEventListener('click', () => document.getElementById(button.dataset.close).close()));
  document.querySelector('#copy-credential').addEventListener('click', async () => {
    const token = document.querySelector('#credential-once').textContent;
    try { await navigator.clipboard.writeText(token); notify('Credential copied. Store it in your secret manager.'); }
    catch { notify('Copy is unavailable. Select and copy the credential manually.', 'error'); }
  });
  window.addEventListener('hashchange', route);
  window.addEventListener('popstate', route);

  window.watchtower = {
    state, ApiError, api: request, escapeHtml: esc, notify,
    route: path => { location.hash = `#/app/${path}`; },
    refreshWorkspaces: async () => { state.workspaces = await request('/api/v1/workspaces'); renderWorkspaceSelect(); },
    signOut,
  };
  window.watchtowerReady = route();
})();
