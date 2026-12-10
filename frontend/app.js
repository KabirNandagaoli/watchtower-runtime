/* Authenticated Watchtower product modules; every data action uses the real API. */
(function () {
  'use strict';

  const wt = window.watchtower;
  const content = document.querySelector('#page-content');
  const labels = { overview: 'Overview', workspaces: 'Workspaces', agents: 'Agents', tasks: 'Tasks', policies: 'Policies', lab: 'Security Lab', approvals: 'Approvals', audit: 'Audit logs', credentials: 'Credentials', developers: 'Developer docs', settings: 'Settings' };
  const reviewPayloads = new Map();
  let activePage = 'overview';
  let toastTimer;

  const esc = wt.escapeHtml;
  const wid = () => wt.state.workspaceId;
  const api = (path, options) => wt.api(path, options);
  const can = permission => permission === 'manage' ? ['owner', 'admin'].includes(wt.state.role)
    : permission === 'approve' ? ['owner', 'admin'].includes(wt.state.role)
      : permission === 'createAgent' ? ['owner', 'admin', 'member'].includes(wt.state.role)
        : permission === 'createTask' ? ['owner', 'admin', 'member'].includes(wt.state.role)
          : false;
  const workspaceApi = suffix => `/api/v1/workspaces/${encodeURIComponent(wid())}${suffix}`;
  const splitList = value => String(value || '').split(',').map(item => item.trim()).filter(Boolean);
  const json = value => JSON.stringify(value);
  const dateTime = value => value ? new Date(value).toLocaleString() : '—';
  const shortId = value => value ? `${value.slice(0, 8)}…` : '—';
  const decisionClass = value => ({ ALLOW: 'decision-allow', BLOCK: 'decision-block', REVIEW: 'decision-review' }[value] || 'decision-neutral');
  const badge = value => `<span class="status-badge ${decisionClass(value)}">${esc(value || 'UNKNOWN')}</span>`;

  function heading(kicker, title, description = '', actions = '') {
    return `<div class="page-heading"><div><p class="eyebrow">${esc(kicker)}</p><h1>${esc(title)}</h1>${description ? `<p class="page-description">${esc(description)}</p>` : ''}</div>${actions ? `<div class="page-actions">${actions}</div>` : ''}</div>`;
  }

  function emptyState(title, description, action = '') {
    return `<section class="empty-state"><span class="empty-icon">◈</span><h2>${esc(title)}</h2><p>${esc(description)}</p>${action}</section>`;
  }

  function inlineError(error, retry = true) {
    return `<section class="inline-error"><span class="error-icon">!</span><div><b>We couldn’t load this view.</b><p>${esc(error.message || 'The service returned an unexpected error.')}</p>${retry ? '<button class="button button-secondary" data-action="retry">Try again</button>' : ''}</div></section>`;
  }

  async function confirm(title, description, buttonText = 'Confirm') {
    const dialog = document.querySelector('#confirm-dialog');
    document.querySelector('#confirm-title').textContent = title;
    document.querySelector('#confirm-copy').textContent = description;
    document.querySelector('#confirm-action').textContent = buttonText;
    return new Promise(resolve => {
      dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), { once: true });
      dialog.showModal();
    });
  }

  async function renderOverview() {
    const [workspaces, metrics, agents, tasks, audit] = await Promise.all([
      api('/api/v1/workspaces'),
      api(workspaceApi('/metrics')),
      api(workspaceApi('/agents')),
      api(workspaceApi('/tasks')),
      api(workspaceApi('/audit-events?limit=200')),
    ]);
    const activeTasks = tasks.filter(task => task.status === 'active');
    const activity = audit.slice(0, 6);
    const allowed = metrics.actions_allowed;
    const blocked = metrics.actions_blocked;
    const reviewed = metrics.review_requests;
    const max = Math.max(allowed, blocked, reviewed, 1);
    const count = document.querySelector('#approval-count');
    count.textContent = metrics.pending_reviews || '';
    count.hidden = !metrics.pending_reviews;

    content.innerHTML = `${heading('WORKSPACE OVERVIEW', 'Authority at a glance.', 'A live view of this workspace’s agents, tasks, decisions, and recent activity.', '<button class="button button-primary" data-action="new-agent">Create agent <span>＋</span></button>')}
      <div class="stat-grid">
        <article class="stat-card"><span>WORKSPACES</span><b>${workspaces.length}</b><small>Available to your account</small></article>
        <article class="stat-card"><span>ACTIVE AGENTS</span><b>${agents.filter(agent => agent.status === 'active').length}</b><small>In this workspace</small></article>
        <article class="stat-card"><span>ACTIVE TASKS</span><b>${activeTasks.length}</b><small>Current task authority</small></article>
        <article class="stat-card"><span>PENDING REVIEW</span><b>${metrics.pending_reviews}</b><small>Awaiting an authorized human decision</small></article>
      </div>
      <div class="overview-grid">
        <section class="panel decision-overview"><div class="panel-heading"><div><p class="eyebrow">PERSISTED RUNTIME RECORDS</p><h2>Decision outcomes</h2></div><a href="#/app/audit" class="text-link">View audit <span>→</span></a></div>
          ${metrics.runtime_actions_attempted || allowed || blocked || reviewed ? `<div class="decision-bars"><div><span>ALLOW</span><i><b class="bar-allow" style="width:${allowed ? Math.max(5, Math.round(allowed / max * 100)) : 0}%"></b></i><strong>${allowed}</strong></div><div><span>REVIEW</span><i><b class="bar-review" style="width:${reviewed ? Math.max(5, Math.round(reviewed / max * 100)) : 0}%"></b></i><strong>${reviewed}</strong></div><div><span>BLOCK</span><i><b class="bar-block" style="width:${blocked ? Math.max(5, Math.round(blocked / max * 100)) : 0}%"></b></i><strong>${blocked}</strong></div></div><p class="panel-note">${metrics.runtime_actions_attempted} runtime dispatch attempts persisted. Counts reflect this workspace’s audit data.</p>` : emptyState('No runtime decisions yet.', 'Use Security Lab to make an operation against a saved task policy. No sample activity is shown.')}
        </section>
        <section class="panel recent-panel"><div class="panel-heading"><div><p class="eyebrow">LATEST RECORDS</p><h2>Recent activity</h2></div><a href="#/app/audit" class="text-link">All events <span>→</span></a></div>
          ${activity.length ? `<div class="activity-list">${activity.map(eventRow).join('')}</div>` : emptyState('Nothing recorded yet.', 'Authorization and runtime events will appear here after a real request.')}
        </section>
      </div>
      <section class="panel quick-panel"><div class="panel-heading"><div><p class="eyebrow">CONTINUE SETUP</p><h2>Build an authority boundary</h2></div></div><div class="quick-links"><a href="#/app/agents"><span>01</span><b>Register an agent</b><small>Define identity and task scope</small><i>→</i></a><a href="#/app/policies"><span>02</span><b>Version a policy</b><small>Set explicit ALLOW, REVIEW, or BLOCK rules</small><i>→</i></a><a href="#/app/lab"><span>03</span><b>Test the gateway</b><small>Run a real task-scoped operation</small><i>→</i></a></div></section>`;
  }

  function eventRow(event) {
    return `<details class="audit-row"><summary><span class="audit-time">${esc(dateTime(event.occurred_at))}</span><span class="audit-action"><b>${esc(event.action || event.event_type)}</b><small>${esc(event.target || 'No target')}</small></span><span class="audit-outcome">${badge(event.decision)}<small>${esc(event.enforcement_status || '')}</small></span></summary><div class="audit-detail"><p>${esc(event.reason || 'No reason recorded.')}</p><dl><div><dt>Event</dt><dd>${esc(event.event_type)}</dd></div><div><dt>Agent</dt><dd>${esc(event.agent_id || '—')}</dd></div><div><dt>Task</dt><dd>${esc(event.task_id || '—')}</dd></div><div><dt>Policy version</dt><dd>${esc(event.policy_version_id || '—')}</dd></div><div><dt>Actor</dt><dd>${esc(event.actor_type || 'system')} · ${esc(event.actor_user_id || event.actor_credential_id || '—')}</dd></div><div><dt>Actual result</dt><dd>${esc(event.actual_result || 'No execution result')}</dd></div></dl></div></details>`;
  }

  async function renderWorkspaces() {
    const [workspaces, selected, members] = await Promise.all([
      api('/api/v1/workspaces'), api(workspaceApi('')), api(workspaceApi('/members')),
    ]);
    const canManageMembers = ['owner', 'admin'].includes(selected.role);
    content.innerHTML = `${heading('TENANT MANAGEMENT', 'Workspaces', 'Keep agents, tasks, policies, and audit history within the workspace that owns them.', '<button class="button button-primary" data-action="new-workspace">Create workspace <span>＋</span></button>')}
      <div class="workspace-grid">${workspaces.map(workspace => `<article class="workspace-card ${workspace.id === wid() ? 'is-selected' : ''}"><div class="workspace-card-top"><span class="workspace-symbol">⌂</span>${workspace.id === wid() ? '<span class="current-label">CURRENT</span>' : `<button class="button button-small button-secondary" data-action="switch-workspace" data-workspace="${esc(workspace.id)}">Switch</button>`}</div><h2>${esc(workspace.name)}</h2><p>${esc(workspace.slug)}</p><div class="workspace-meta"><span>${esc(workspace.role)}</span><span>${esc(workspace.status)}</span></div></article>`).join('')}</div>
      <section class="panel"><div class="panel-heading"><div><p class="eyebrow">CURRENT WORKSPACE</p><h2>${esc(selected.name)}</h2></div><span class="status-badge decision-neutral">${esc(selected.role)}</span></div><p class="muted">Workspace ID <code>${esc(selected.id)}</code></p><h3 class="subheading">Members <span class="count-chip">${members.length}</span></h3>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Member</th><th>Role</th><th>Status</th><th>Joined</th><th></th></tr></thead><tbody>${members.map(member => `<tr><td><b>${esc(member.email)}</b></td><td>${canManageMembers && member.role !== 'owner' ? `<select aria-label="Role for ${esc(member.email)}" data-member-role="${esc(member.user_id)}"><option value="member" ${member.role === 'member' ? 'selected' : ''}>Member</option><option value="viewer" ${member.role === 'viewer' ? 'selected' : ''}>Viewer</option>${selected.role === 'owner' ? `<option value="admin" ${member.role === 'admin' ? 'selected' : ''}>Administrator</option>` : ''}</select>` : esc(member.role)}</td><td>${esc(member.status)}</td><td>${esc(dateTime(member.joined_at))}</td><td>${canManageMembers && member.role !== 'owner' ? `<button class="button button-small button-danger-quiet" data-action="remove-member" data-user="${esc(member.user_id)}">Remove</button>` : ''}</td></tr>`).join('')}</tbody></table></div>
        ${canManageMembers ? `<form id="invite-form" class="inline-form"><div><p class="eyebrow">INVITE A MEMBER</p><h3>Verified email invitation</h3><p class="muted">The invitee must accept and verify the invited email before joining.</p></div><label>Email<input name="email" type="email" required autocomplete="off"></label><label>Role<select name="role"><option value="member">Member</option><option value="viewer">Viewer</option>${selected.role === 'owner' ? '<option value="admin">Administrator</option>' : ''}</select></label><button class="button button-primary" type="submit">Send invitation</button></form><p id="invite-result" class="form-message" role="status"></p>` : '<p class="notice-banner">Your role can view workspace membership but cannot manage invitations.</p>'}
      </section>`;
    document.querySelector('#invite-form')?.addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget; if (!form.reportValidity()) return;
      const button = form.querySelector('button'); button.disabled = true; button.textContent = 'Sending…';
      try {
        const response = await api(workspaceApi('/invitations'), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: json(Object.fromEntries(new FormData(form))) });
        document.querySelector('#invite-result').textContent = `Invitation email sent to ${response.email}.`;
        form.reset();
      } catch (error) { document.querySelector('#invite-result').textContent = error.status === 503 ? 'Invitation email is not configured on this server; no invitation was sent.' : error.message; }
      finally { button.disabled = false; button.textContent = 'Send invitation'; }
    });
    document.querySelectorAll('[data-member-role]').forEach(select => select.addEventListener('change', async event => {
      const target = event.currentTarget;
      try { await api(workspaceApi(`/members/${encodeURIComponent(target.dataset.memberRole)}`), { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: json({ role: target.value }) }); wt.notify('Member role updated.'); }
      catch (error) { wt.notify(error.message, 'error'); render('workspaces'); }
    }));
  }

  async function renderAgents() {
    const [agents, tasks] = await Promise.all([api(workspaceApi('/agents')), api(workspaceApi('/tasks'))]);
    const activeAgents = agents.filter(agent => agent.status === 'active');
    content.innerHTML = `${heading('IDENTITIES & AUTHORITY', 'Agents', 'Agents are separate from human accounts. Each agent begins with a task-specific authority record.', can('createAgent') ? '<button class="button button-primary" data-action="new-agent">Create agent <span>＋</span></button>' : '')}
      ${agents.length ? `<div class="agent-grid">${agents.map(agent => { const agentTasks = tasks.filter(task => task.agent_id === agent.id); return `<article class="agent-card"><div class="agent-card-heading"><span class="agent-avatar">${esc((agent.name || 'A').slice(0, 1).toUpperCase())}</span><span class="status-badge ${agent.status === 'active' ? 'status-active' : 'status-muted'}">${esc(agent.status)}</span></div><p class="eyebrow">${esc(agent.framework || 'CUSTOM')} · ${esc(agent.model || 'MODEL NOT SET')}</p><h2>${esc(agent.name)}</h2><p class="agent-purpose">${esc(agent.purpose || 'No purpose provided.')}</p><div class="agent-task-preview"><small>PRIMARY TASK</small><p>${esc(agent.task || 'No task description')}</p></div><div class="tag-row">${(agent.permissions || []).slice(0, 3).map(permission => `<span class="scope-tag">${esc(permission)}</span>`).join('') || '<span class="scope-tag scope-empty">No task permissions</span>'}<span class="scope-tag">${agentTasks.length} task${agentTasks.length === 1 ? '' : 's'}</span></div><div class="card-actions"><a class="button button-secondary button-small" href="#/app/tasks">View tasks</a><a class="button button-secondary button-small" href="#/app/credentials" data-agent-filter="${esc(agent.id)}">Credentials</a>${can('manage') && agent.status === 'active' ? `<button class="button button-danger-quiet button-small" data-action="revoke-agent" data-agent="${esc(agent.id)}">Disable</button>` : ''}</div></article>`; }).join('')}</div>` : emptyState('No agents in this workspace.', 'Register an agent and its first task. You can add more tasks and configure policies after creation.', can('createAgent') ? '<button class="button button-primary" data-action="new-agent">Create first agent</button>' : '')}
      <p class="page-footnote">Agent status and task authority are read from the selected workspace. Process execution is disabled.</p>`;
    content.querySelectorAll('[data-agent-filter]').forEach(link => link.addEventListener('click', () => sessionStorage.setItem('watchtower-credential-agent', link.dataset.agentFilter)));
  }

  async function renderTasks() {
    const [tasks, agents] = await Promise.all([api(workspaceApi('/tasks')), api(workspaceApi('/agents'))]);
    const activeTasks = tasks.filter(task => task.status === 'active');
    content.innerHTML = `${heading('TASK-SCOPED AUTHORITY', 'Tasks', 'A task defines the agent’s purpose, permitted operations, and exact task-relative paths.', can('createTask') && agents.length ? '<a class="button button-primary" href="#task-create">Create task <span>＋</span></a>' : '')}
      ${tasks.length ? `<section class="panel"><div class="table-wrap"><table class="data-table"><thead><tr><th>Task</th><th>Agent</th><th>Permissions</th><th>Allowed paths</th><th>Status</th><th></th></tr></thead><tbody>${tasks.map(task => { const agent = agents.find(row => row.id === task.agent_id); const authority = task.authority_context || {}; return `<tr><td><b>${esc(task.name)}</b><small>${esc(task.description)}</small><code>${esc(shortId(task.id))}</code></td><td>${esc(agent?.name || shortId(task.agent_id))}</td><td>${(authority.permissions || []).map(x => `<span class="scope-tag">${esc(x)}</span>`).join('') || '—'}</td><td>${(authority.allowed_paths || []).map(x => `<code class="path-code">${esc(x)}</code>`).join(' ') || '—'}</td><td><span class="status-badge ${task.status === 'active' ? 'status-active' : 'status-muted'}">${esc(task.status)}</span></td><td>${can('manage') && task.status === 'active' ? `<button class="button button-small button-danger-quiet" data-action="revoke-task" data-task="${esc(task.id)}">Revoke</button>` : ''}</td></tr>`; }).join('')}</tbody></table></div></section>` : emptyState('No tasks yet.', 'Creating an agent creates its first task. Additional tasks can be given separate authority.', can('createAgent') ? '<button class="button button-primary" data-action="new-agent">Create agent and first task</button>' : '')}
      ${can('createTask') && agents.length ? `<section class="panel" id="task-create"><div class="panel-heading"><div><p class="eyebrow">NEW TASK</p><h2>Define a separate task boundary</h2></div></div><form id="task-form" class="form-grid"><label>Agent<select name="agent_id" required>${agents.filter(agent => agent.status === 'active').map(agent => `<option value="${esc(agent.id)}">${esc(agent.name)}</option>`).join('')}</select></label><label>Task name<input name="name" required maxlength="160"></label><label class="span-two">Task description<textarea name="description" required maxlength="4000"></textarea></label><label>Permissions<input name="permissions" placeholder="workspace:read, workspace:write"></label><label>Allowed task-relative paths<input name="allowed_paths" placeholder="src/file.ts, test/file.test.ts"></label><div class="span-two"><button class="button button-primary" type="submit">Create task</button><p class="form-message" id="task-result" role="status"></p></div></form></section>` : ''}`;
    document.querySelector('#task-form')?.addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget; if (!form.reportValidity()) return;
      const data = Object.fromEntries(new FormData(form)); const button = form.querySelector('button[type="submit"]');
      button.disabled = true; button.textContent = 'Creating…';
      try {
        await api(workspaceApi(`/agents/${encodeURIComponent(data.agent_id)}/tasks`), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: json({ name: data.name, description: data.description, authority_context: { permissions: splitList(data.permissions), allowed_paths: splitList(data.allowed_paths) } }) });
        wt.notify('Task created. Configure its policy before using the runtime.'); await render('tasks');
      } catch (error) { document.querySelector('#task-result').textContent = error.message; }
      finally { button.disabled = false; button.textContent = 'Create task'; }
    });
  }

  async function renderPolicies() {
    const [policies, tasks, agents] = await Promise.all([api(workspaceApi('/policies')), api(workspaceApi('/tasks')), api(workspaceApi('/agents'))]);
    const canManage = ['owner', 'admin'].includes(wt.state.role);
    const list = await Promise.all(policies.map(async policy => {
      const versions = await api(workspaceApi(`/policies/${encodeURIComponent(policy.id)}/versions`));
      return { ...policy, versions, current: versions.find(item => item.id === policy.current_version_id) || versions.at(-1) };
    }));
    const activeTasks = tasks.filter(task => task.status === 'active');
    content.innerHTML = `${heading('VERSIONED AUTHORITY', 'Policies', 'Immutable policy versions are bound to one workspace, agent, and task. The gateway evaluates the current version before execution.', '')}
      ${list.length ? `<div class="policy-list">${list.map(policy => { const agent = agents.find(item => item.id === policy.agent_id); const task = tasks.find(item => item.id === policy.task_id); return `<details class="policy-card"><summary><span class="policy-symbol">◈</span><span class="policy-title"><b>${esc(policy.name)}</b><small>${esc(agent?.name || shortId(policy.agent_id))} · ${esc(task?.name || shortId(policy.task_id))}</small></span><span class="status-badge ${policy.status === 'active' ? 'status-active' : 'status-muted'}">${esc(policy.status)}</span><span class="policy-version">v${esc(policy.current?.version || '?')}</span><span class="chevron">⌄</span></summary><div class="policy-detail"><p>${esc(policy.description || 'No policy description.')}</p><p class="muted">Policy ID <code>${esc(policy.id)}</code> · ${policy.versions.length} immutable version${policy.versions.length === 1 ? '' : 's'}</p>${policy.current?.document?.rules?.length ? `<div class="table-wrap"><table class="data-table compact-table"><thead><tr><th>Operation</th><th>Exact path</th><th>Decision</th></tr></thead><tbody>${policy.current.document.rules.map(rule => `<tr><td>${esc(rule.operation)}</td><td><code>${esc(rule.path)}</code></td><td>${badge(rule.decision)}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">The current policy version has no rules.</p>'}<p class="page-footnote">Version ${esc(policy.current?.version || '?')} · Published ${esc(dateTime(policy.current?.created_at))}</p></div></details>`; }).join('')}</div>` : emptyState('No policy versions in this workspace.', 'Create a task-specific policy before running an operation through Security Lab.')}
      ${canManage && activeTasks.length ? `<section class="panel policy-editor"><div class="panel-heading"><div><p class="eyebrow">POLICY VERSION EDITOR</p><h2>${list.length ? 'Publish a new version' : 'Create the first policy'}</h2><p class="muted">Saving changes creates an immutable version. Rules match an exact operation and exact path.</p></div></div><form id="policy-form" class="form-grid"><label class="span-two">Agent and task<select name="task_key" required>${activeTasks.map(task => { const agent = agents.find(item => item.id === task.agent_id); return `<option value="${esc(task.agent_id)}|${esc(task.id)}">${esc(agent?.name || 'Agent')} · ${esc(task.name)}</option>`; }).join('')}</select></label><label>Operation<select name="operation"><option value="read">Read file</option><option value="write">Write file</option></select></label><label>Decision<select name="decision"><option>ALLOW</option><option>REVIEW</option><option>BLOCK</option></select></label><label class="span-two">Exact task-relative path<input name="path" required maxlength="2000" placeholder="src/checkout.ts"></label><label>Policy name<input name="name" required maxlength="160" value="Task authority"></label><label>Description<input name="description" maxlength="4000" placeholder="Optional policy context"></label><div class="span-two"><button class="button button-primary" type="submit">Save immutable policy version</button><p id="policy-result" class="form-message" role="status"></p></div></form></section>` : canManage ? emptyState('Create an active task first.', 'Policies must be tied to an agent and task. Create one in Tasks.') : '<p class="notice-banner">Your workspace role can view policy versions but cannot change them.</p>'}`;
    document.querySelector('#policy-form')?.addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget; if (!form.reportValidity()) return;
      const values = Object.fromEntries(new FormData(form)); const [agent_id, task_id] = values.task_key.split('|');
      const button = form.querySelector('button[type="submit"]'); button.disabled = true; button.textContent = 'Saving…';
      try {
        const existing = list.find(policy => policy.agent_id === agent_id && policy.task_id === task_id && policy.status === 'active');
        const document = existing ? JSON.parse(JSON.stringify(existing.current.document)) : { version: 1, rules: [] };
        document.rules = document.rules.filter(rule => !(rule.operation === values.operation && rule.path === values.path));
        document.rules.push({ operation: values.operation, path: values.path, decision: values.decision });
        if (existing) {
          await api(workspaceApi(`/policies/${encodeURIComponent(existing.id)}/versions`), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: json({ document }) });
        } else {
          await api(workspaceApi('/policies'), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: json({ name: values.name, description: values.description, agent_id, task_id, document }) });
        }
        wt.notify('Policy saved as an immutable version.'); await render('policies');
      } catch (error) { document.querySelector('#policy-result').textContent = error.message; }
      finally { button.disabled = false; button.textContent = 'Save immutable policy version'; }
    });
  }

  async function renderLab() {
    const [agents, tasks, policies] = await Promise.all([api(workspaceApi('/agents')), api(workspaceApi('/tasks')), api(workspaceApi('/policies'))]);
    const activeTasks = tasks.filter(task => task.status === 'active');
    const hasAgent = agents.some(agent => agent.status === 'active') && activeTasks.length;
    content.innerHTML = `${heading('LIVE AUTHORIZATION GATEWAY', 'Security Lab', 'This page sends real requests through the persisted policy evaluator and ControlledRuntime. It does not simulate a decision.', '')}
      <div class="lab-grid"><section class="panel lab-form-panel"><div class="panel-heading"><div><p class="eyebrow">REQUEST AN OPERATION</p><h2>Run against current authority</h2></div><span class="gateway-chip"><i></i> GATEWAY</span></div>
        ${hasAgent ? `<form id="runtime-form" class="form-grid"><label class="span-two">Agent and task<select name="task_id" required>${activeTasks.map(task => { const agent = agents.find(item => item.id === task.agent_id); return agent?.status === 'active' ? `<option value="${esc(agent.id)}|${esc(task.id)}">${esc(agent.name)} · ${esc(task.name)}</option>` : ''; }).join('')}</select></label><label>Operation<select name="operation"><option value="write">Write file</option><option value="read">Read file</option></select></label><label>Task-relative path<input name="target" required maxlength="2000" placeholder="example.txt"></label><label class="span-two">Content for write<textarea name="content" maxlength="100000" placeholder="The exact content submitted to the runtime"></textarea></label><div class="span-two"><p class="muted">Current policies: ${policies.filter(policy => policy.status === 'active').length}. No policy is created or changed by this test.</p><button class="button button-primary" type="submit">Authorize and run</button><p id="runtime-result-message" class="form-message" role="status"></p></div></form>` : emptyState('Create an active agent and task first.', 'Then publish an exact-path policy. The lab only executes what the current gateway authorizes.', '<a class="button button-primary" href="#/app/agents">Create agent</a>')}
      </section><section class="panel lab-result-panel"><p class="eyebrow">LATEST RESPONSE</p><h2>Decision and execution</h2><div id="runtime-result">${emptyState('No request submitted.', 'The decision, enforcement status, and actual runtime result appear here after a real request.')}</div></section></div>
      <section class="three-outcomes"><article><span class="decision-label allow-text">ALLOW</span><b>Authorized request</b><small>May execute only if the current task, exact path, and policy all allow it.</small></article><article><span class="decision-label review-text">REVIEW</span><b>Human decision</b><small>Persists a pending request. It does not execute until approval and exact resubmission.</small></article><article><span class="decision-label block-text">BLOCK</span><b>Denied request</b><small>The gateway prevents dispatch and records the reason.</small></article></section>`;
    document.querySelector('#runtime-form')?.addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget; if (!form.reportValidity()) return;
      const data = Object.fromEntries(new FormData(form)); const [agent_id, task_id] = data.task_id.split('|');
      const payload = { agent_id, task_id, operation: data.operation, target: data.target, content: data.content || '' };
      const button = form.querySelector('button[type="submit"]'); button.disabled = true; button.textContent = 'Evaluating…';
      document.querySelector('#runtime-result-message').textContent = '';
      try {
        const result = await api(workspaceApi('/runtime/actions'), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: json(payload) });
        if (result.decision === 'REVIEW' && result.review_request_id) reviewPayloads.set(result.review_request_id, payload);
        renderRuntimeResult(result);
      } catch (error) { document.querySelector('#runtime-result-message').textContent = error.message; }
      finally { button.disabled = false; button.textContent = 'Authorize and run'; }
    });
  }

  function renderRuntimeResult(result) {
    const canProceed = result.decision === 'REVIEW' && reviewPayloads.has(result.review_request_id);
    document.querySelector('#runtime-result').innerHTML = `<div class="runtime-result-card ${decisionClass(result.decision)}"><div class="result-heading"><span class="result-orb">${result.decision === 'ALLOW' ? '✓' : result.decision === 'REVIEW' ? 'Ⅱ' : '×'}</span><div><p class="eyebrow">AUTHORIZATION DECISION</p><h3>${esc(result.decision)}</h3></div>${badge(result.enforcement_status)}</div><dl class="result-facts"><div><dt>Operation</dt><dd>${esc(result.action)} · <code>${esc(result.target)}</code></dd></div><div><dt>Execution</dt><dd>${esc(result.enforcement_status)}</dd></div><div><dt>Actual result</dt><dd>${esc(result.actual_result || 'No operation executed')}</dd></div><div><dt>Reason</dt><dd>${esc(result.reason)}</dd></div><div><dt>Policy version</dt><dd>${esc(result.policy_version_id || 'Unavailable')}</dd></div><div><dt>Audit event</dt><dd>${esc(result.id)}</dd></div></dl>${result.review_request_id ? `<p class="notice-banner">This request is pending. No operation ran. Review request <code>${esc(result.review_request_id)}</code>.</p>` : ''}${canProceed ? `<a class="button button-secondary" href="#/app/approvals">Review this request <span>→</span></a>` : ''}</div>`;
  }

  async function renderApprovals() {
    if (!can('approve')) { content.innerHTML = `${heading('HUMAN AUTHORIZATION', 'Approvals', 'Pending requests can only be reviewed by a workspace owner or administrator.')}${emptyState('Approval access is restricted.', 'Your current role can view workspace data but cannot approve or reject runtime requests.')}`; return; }
    const rows = await api(workspaceApi('/authorization/reviews?limit=100'));
    const pending = rows.filter(row => row.state === 'pending');
    content.innerHTML = `${heading('HUMAN AUTHORIZATION', 'Review requests', 'Approval records a human decision. It does not execute the request or change standing policy.')}
      ${pending.length ? `<div class="review-list">${pending.map(item => `<article class="review-card" data-review="${esc(item.id)}"><div class="review-card-heading"><span class="decision-label review-text">REVIEW REQUIRED</span><span class="muted">Expires ${esc(dateTime(item.expires_at))}</span></div><h2>${esc(item.operation)} <code>${esc(item.target)}</code></h2><p>${esc(item.reason || 'This operation matches a rule requiring human review.')}</p><dl class="review-context"><div><dt>Agent</dt><dd>${esc(item.agent_id)}</dd></div><div><dt>Task</dt><dd>${esc(item.task_id)}</dd></div><div><dt>Policy version</dt><dd>${esc(item.policy_version_id)}</dd></div><div><dt>Request</dt><dd>${esc(shortId(item.id))}</dd></div></dl><label>Decision reason<input data-review-reason="${esc(item.id)}" maxlength="1000" placeholder="Record why this request is approved or rejected"></label><div class="card-actions"><button class="button button-primary" data-action="approve-review" data-review-id="${esc(item.id)}">Approve exact request</button><button class="button button-danger-quiet" data-action="reject-review" data-review-id="${esc(item.id)}">Reject</button></div><p class="notice-banner">Approval is single-use and tied to this operation, payload, task, and policy version. The agent must explicitly resubmit.</p></article>`).join('')}</div>` : emptyState('No pending reviews.', 'Requests requiring a human decision will appear here. No approval is fabricated.')}`;
  }

  async function decideReview(id, decision) {
    const field = document.querySelector(`[data-review-reason="${CSS.escape(id)}"]`);
    const reason = field?.value || '';
    if (decision === 'reject' && !reason.trim()) { field?.focus(); wt.notify('Add a reason before rejecting a request.', 'error'); return; }
    try {
      await api(workspaceApi(`/authorization/reviews/${encodeURIComponent(id)}/${decision}`), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: json({ reason }) });
      if (decision === 'approve' && reviewPayloads.has(id)) {
        const approved = await confirm('Approval recorded.', 'The exact request is approved for one use. Continue by explicitly resubmitting the original operation now?', 'Resubmit exact request');
        if (approved) await resubmitApproved(id);
        else { wt.notify('Approval recorded. The operation did not run; the agent must resubmit it.'); await render('approvals'); }
      } else {
        wt.notify(decision === 'approve' ? 'Approval recorded. The agent must resubmit the exact request.' : 'Request rejected.');
        await render('approvals');
      }
    } catch (error) { wt.notify(error.message, 'error'); await render('approvals'); }
  }

  async function resubmitApproved(id) {
    const payload = reviewPayloads.get(id);
    if (!payload) return;
    try {
      const result = await api(workspaceApi('/runtime/actions'), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: json({ ...payload, approval_request_id: id }) });
      reviewPayloads.delete(id); await render('lab');
      renderRuntimeResult(result); wt.notify('Exact operation resubmitted through the gateway.');
    } catch (error) { reviewPayloads.delete(id); wt.notify(`Resubmission stopped: ${error.message}`, 'error'); await render('approvals'); }
  }

  async function renderAudit() {
    const events = await api(workspaceApi('/audit-events?limit=500'));
    content.innerHTML = `${heading('ATTRIBUTABLE HISTORY', 'Audit logs', 'Persistent authorization decisions and execution outcomes for this workspace.')}
      <section class="panel audit-panel"><div class="audit-controls"><label class="search-field"><span>⌕</span><input id="audit-search" type="search" placeholder="Search action, target, agent, task, actor…" aria-label="Search audit logs"></label><label class="filter-field"><span>Decision</span><select id="audit-filter"><option value="all">All decisions</option><option>ALLOW</option><option>REVIEW</option><option>BLOCK</option></select></label><span class="audit-total"><b id="audit-visible-count">${events.length}</b> of ${events.length} records</span></div><div id="audit-list">${events.length ? events.map(eventRow).join('') : emptyState('No audit records yet.', 'Run a real operation in Security Lab to create an attributable record.')}</div></section>`;
    const applyFilter = () => {
      const query = document.querySelector('#audit-search').value.trim().toLowerCase();
      const decision = document.querySelector('#audit-filter').value;
      const filtered = events.filter(event => (decision === 'all' || event.decision === decision)
        && [event.action, event.target, event.agent_id, event.task_id, event.actor_user_id, event.actor_credential_id, event.event_type, event.reason].some(value => String(value || '').toLowerCase().includes(query)));
      document.querySelector('#audit-visible-count').textContent = filtered.length;
      document.querySelector('#audit-list').innerHTML = filtered.length ? filtered.map(eventRow).join('') : emptyState('No matching events.', 'Try a different search term or decision filter.');
    };
    document.querySelector('#audit-search').addEventListener('input', applyFilter);
    document.querySelector('#audit-filter').addEventListener('change', applyFilter);
  }

  async function renderCredentials() {
    const [agents, tasks] = await Promise.all([api(workspaceApi('/agents')), api(workspaceApi('/tasks'))]);
    const activePairs = tasks.filter(task => task.status === 'active' && agents.some(agent => agent.id === task.agent_id && agent.status === 'active'));
    const allowed = can('manage');
    const selected = sessionStorage.getItem('watchtower-credential-agent') || '';
    content.innerHTML = `${heading('AGENT ACCESS', 'Credentials', 'Independent agent tokens are bound to one workspace, agent, and task. Raw tokens are shown only once.', '')}
      ${allowed ? `<section class="panel"><div class="credential-toolbar"><label>Agent and task<select id="credential-context">${activePairs.map(task => { const agent = agents.find(item => item.id === task.agent_id); const key = `${agent.id}|${task.id}`; return `<option value="${esc(key)}" ${agent.id === selected ? 'selected' : ''}>${esc(agent.name)} · ${esc(task.name)}</option>`; }).join('')}</select></label><button class="button button-primary" id="issue-credential" ${activePairs.length ? '' : 'disabled'}>Issue task credential <span>＋</span></button></div><p class="muted">A token cannot be retrieved after issuance. Rotation is manual: issue the replacement, update the agent’s secret, verify it, then revoke the previous token.</p><div id="credential-list"></div></section>` : emptyState('Credential management is restricted.', 'Only workspace owners and administrators can issue or revoke agent credentials.')}`;
    const context = document.querySelector('#credential-context');
    async function loadCredentials() {
      if (!context?.value) { document.querySelector('#credential-list').innerHTML = emptyState('No active agent tasks.', 'Create an active agent and task first.'); return; }
      const [agent_id, task_id] = context.value.split('|');
      const credentials = await api(workspaceApi(`/agents/${encodeURIComponent(agent_id)}/tasks/${encodeURIComponent(task_id)}/credentials`));
      document.querySelector('#credential-list').innerHTML = credentials.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Name</th><th>Status</th><th>Scopes</th><th>Expires</th><th>Last used</th><th></th></tr></thead><tbody>${credentials.map(item => `<tr><td><b>${esc(item.name)}</b><small>${esc(shortId(item.id))} · issued ${esc(dateTime(item.created_at))}</small></td><td><span class="status-badge ${item.status === 'active' ? 'status-active' : 'status-muted'}">${esc(item.status)}</span></td><td>${(item.scopes || []).map(scope => `<span class="scope-tag">${esc(scope)}</span>`).join('')}</td><td>${esc(dateTime(item.expires_at))}</td><td>${esc(dateTime(item.last_used_at))}</td><td>${item.status === 'active' ? `<button class="button button-small button-danger-quiet" data-action="revoke-credential" data-agent="${esc(agent_id)}" data-task="${esc(task_id)}" data-credential="${esc(item.id)}">Revoke</button>` : ''}</td></tr>`).join('')}</tbody></table></div>` : emptyState('No credentials for this task.', 'Issue a credential to connect a separate agent process to this exact task.');
    }
    context?.addEventListener('change', loadCredentials);
    document.querySelector('#issue-credential')?.addEventListener('click', () => {
      document.querySelector('#credential-name-form').reset();
      document.querySelector('#credential-name-form input[name=name]').value = 'developer-agent';
      document.querySelector('#credential-name-dialog').showModal();
    });
    document.querySelector('#credential-name-form').onsubmit = async event => {
      event.preventDefault(); const form = event.currentTarget;
      if (!form.reportValidity() || !context?.value) return;
      const button = form.querySelector('button[type=submit]'); button.disabled = true; button.textContent = 'Issuing…';
      const [agent_id, task_id] = context.value.split('|');
      try {
        const issued = await api(workspaceApi(`/agents/${encodeURIComponent(agent_id)}/tasks/${encodeURIComponent(task_id)}/credentials`), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: json({ name: new FormData(form).get('name').trim(), expires_in_days: 30 }) });
        document.querySelector('#credential-name-dialog').close();
        document.querySelector('#credential-once').textContent = issued.token;
        document.querySelector('#credential-dialog').showModal();
        await loadCredentials();
      } catch (error) { wt.notify(error.message, 'error'); }
      finally { button.disabled = false; button.textContent = 'Issue credential'; }
    };
    document.querySelector('#credential-dialog').onclose = () => { document.querySelector('#credential-once').textContent = ''; };
    if (allowed) await loadCredentials();
  }

  async function renderDevelopers() {
    content.innerHTML = `${heading('BUILD WITH WATCHTOWER', 'Developer docs', 'Connect through the TypeScript SDK. Every operation is authenticated and re-evaluated by the server-side gateway.')}
      <div class="docs-layout"><nav class="docs-toc" aria-label="Developer documentation"><a href="#sdk-install">Install</a><a href="#sdk-auth">Credentials</a><a href="#sdk-use">Use the SDK</a><a href="#sdk-decisions">Decision handling</a><a href="#sdk-limits">Current limits</a></nav><div class="docs-content">
        <section class="docs-section" id="sdk-install"><p class="eyebrow">01 · INSTALLATION</p><h2>Install from a Watchtower checkout</h2><p>The package is available in the repository at <code>sdk/</code>. It uses Node’s built-in fetch and has no runtime dependencies.</p><pre><code>npm install /path/to/watchtower-runtime/sdk</code></pre><p>Node.js 18 or later is required. Until the SDK is published, install it from the source checkout.</p></section>
        <section class="docs-section" id="sdk-auth"><p class="eyebrow">02 · AGENT CREDENTIAL</p><h2>Keep agent identity separate</h2><p>A workspace owner or administrator issues a credential for one workspace, agent, and task. The raw token is returned once; Watchtower stores only its hash.</p><pre><code>Authorization: Bearer wt_agent_…</code></pre><p>Provide the token through a secret manager or protected process environment. Never put it in browser code, source control, a URL, or logs.</p></section>
        <section class="docs-section" id="sdk-use"><p class="eyebrow">03 · CLIENT</p><h2>Submit task-scoped file operations</h2><pre><code>import { WatchtowerClient } from '@watchtower/runtime';

const watchtower = new WatchtowerClient({
  baseUrl: process.env.WATCHTOWER_BASE_URL,
  workspaceId: process.env.WATCHTOWER_WORKSPACE_ID,
  agentId: process.env.WATCHTOWER_AGENT_ID,
  taskId: process.env.WATCHTOWER_TASK_ID,
  credential: process.env.WATCHTOWER_AGENT_CREDENTIAL,
});

const result = await watchtower.write('reports/result.txt', 'Authorized output');</code></pre><p>Available methods: <code>read(path)</code> and <code>write(path, content)</code>. There is no process-execution method or direct runtime bypass.</p></section>
        <section class="docs-section" id="sdk-decisions"><p class="eyebrow">04 · DECISIONS</p><h2>Handle all three outcomes</h2><div class="docs-outcomes"><p><b class="allow-text">ALLOW</b> The server permitted and dispatched the operation. Check <code>actual_result</code>.</p><p><b class="review-text">REVIEW</b> The operation remains pending. A human must approve it; the agent must explicitly resubmit the exact request.</p><p><b class="block-text">BLOCK</b> The operation did not execute. Inspect the recorded reason and revise the authorized task or policy.</p></div><p>Do not retry automatically after a transport timeout; inspect the persisted execution attempt first.</p></section>
        <section class="docs-section" id="sdk-limits"><p class="eyebrow">05 · BETA BOUNDARIES</p><h2>Know what is supported</h2><ul><li>Task-scoped file read and write through the existing ControlledRuntime.</li><li>Agent credentials expire within 90 days and can be revoked by an owner/admin.</li><li>Arbitrary process execution, delegation, dynamic execution graphs, and an OS sandbox are not provided.</li><li>Human approval is exact and single-use; it does not change standing policy.</li><li>Credential rotation is manual; no agent-side rotation endpoint exists.</li></ul></section>
        <section class="docs-links"><a href="/docs" target="_blank" rel="noreferrer">FastAPI reference <span>↗</span></a><a href="/openapi.json" target="_blank" rel="noreferrer">OpenAPI schema <span>↗</span></a><a href="https://github.com/KabirNandagaoli/watchtower-runtime/tree/codex/phase1-foundation/sdk" target="_blank" rel="noreferrer">SDK source <span>↗</span></a></section>
      </div></div>`;
  }

  async function renderSettings() {
    const [workspace, memberships] = await Promise.all([api(workspaceApi('')), api('/api/v1/workspaces')]);
    content.innerHTML = `${heading('ACCOUNT & SECURITY', 'Settings', 'Review your current account and workspace context. Unsupported settings are not shown as working controls.')}
      <div class="settings-grid"><section class="panel"><p class="eyebrow">SIGNED-IN ACCOUNT</p><h2>${esc(wt.state.user?.email || 'Account')}</h2><p class="muted">Human account session is separate from all agent credentials.</p><dl class="settings-facts"><div><dt>Account ID</dt><dd><code>${esc(wt.state.user?.id || '—')}</code></dd></div><div><dt>Email verification</dt><dd>${wt.state.user?.email_verified ? 'Verified' : 'Not verified'}</dd></div><div><dt>Session</dt><dd>Server-side, revocable session</dd></div></dl><a class="button button-secondary" href="#/forgot">Password recovery</a></section><section class="panel"><p class="eyebrow">CURRENT WORKSPACE</p><h2>${esc(workspace.name)}</h2><p class="muted">Workspace data is selected per request and isolated server-side.</p><dl class="settings-facts"><div><dt>Workspace ID</dt><dd><code>${esc(workspace.id)}</code></dd></div><div><dt>Your role</dt><dd>${esc(workspace.role)}</dd></div><div><dt>Account workspaces</dt><dd>${memberships.length}</dd></div></dl><a class="button button-secondary" href="#/app/workspaces">Manage workspace</a></section></div>
      <section class="notice-banner settings-notice"><b>Credential safety</b><span>Agent tokens are visible once at issuance. Rotate manually, revoke from Credentials, and never use a human session cookie in an agent process.</span></section>`;
  }

  async function render(page = 'overview') {
    const normalized = labels[page] ? page : 'overview';
    activePage = normalized;
    const routeLabel = labels[normalized];
    document.querySelector('#breadcrumb-current').textContent = routeLabel;
    document.querySelectorAll('.app-nav [data-route]').forEach(link => link.classList.toggle('is-active', link.dataset.route === normalized));
    document.querySelector('#profile-menu').hidden = true;
    document.querySelector('#profile-trigger').setAttribute('aria-expanded', 'false');
    document.querySelector('#app-sidebar').classList.remove('is-open');
    document.querySelector('#app-backdrop').hidden = true;
    content.innerHTML = '<div class="loading-view"><span class="spinner"></span><p>Loading workspace data…</p></div>';
    const pages = { overview: renderOverview, workspaces: renderWorkspaces, agents: renderAgents, tasks: renderTasks, policies: renderPolicies, lab: renderLab, approvals: renderApprovals, audit: renderAudit, credentials: renderCredentials, developers: renderDevelopers, settings: renderSettings };
    try { await pages[normalized](); }
    catch (error) { content.innerHTML = inlineError(error); }
    document.querySelector('#page-content').focus({ preventScroll: true });
  }

  function openWorkspaceDialog() {
    document.querySelector('#workspace-form').reset();
    document.querySelector('#workspace-dialog').showModal();
  }

  document.querySelector('#workspace-form').addEventListener('submit', async event => {
    event.preventDefault(); const form = event.currentTarget;
    if (!form.reportValidity()) return;
    const button = form.querySelector('button[type=submit]'); button.disabled = true; button.textContent = 'Creating…';
    try {
      const created = await api('/api/v1/workspaces', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: json({ name: new FormData(form).get('name').trim() }) });
      await wt.refreshWorkspaces();
      document.querySelector('#wt-workspace').value = created.id;
      document.querySelector('#wt-workspace').dispatchEvent(new Event('change'));
      document.querySelector('#workspace-dialog').close();
      wt.notify(`Workspace “${created.name}” created.`);
      await render('workspaces');
    } catch (error) { document.querySelector('#workspace-result').textContent = error.message; }
    finally { button.disabled = false; button.textContent = 'Create workspace'; }
  });

  document.querySelector('#agent-form').addEventListener('submit', async event => {
    event.preventDefault(); const form = event.currentTarget;
    if (!form.reportValidity()) return;
    const values = Object.fromEntries(new FormData(form)); const split = key => splitList(values[key]);
    const payload = { name: values.name, purpose: values.purpose, task: values.task, model: values.model, framework: values.framework, tools: split('tools'), data: split('data'), allowed_paths: split('allowed_paths'), permissions: split('permissions'), limits: { note: values.limits }, approval_requirements: values.approval_requirements };
    const button = form.querySelector('button[type="submit"]'); button.disabled = true; button.textContent = 'Creating…';
    try {
      await api('/api/agents', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: json(payload) });
      document.querySelector('#agent-dialog').close(); form.reset(); wt.notify('Agent and initial task created. Configure a policy before running actions.'); await render('agents');
    } catch (error) { wt.notify(error.message, 'error'); }
    finally { button.disabled = false; button.textContent = 'Create agent and task'; }
  });

  document.querySelector('#agent-dialog').addEventListener('click', event => { if (event.target === event.currentTarget) event.currentTarget.close(); });

  content.addEventListener('click', async event => {
    const button = event.target.closest('[data-action]');
    if (!button) return;
    const action = button.dataset.action;
    if (action === 'new-agent') { document.querySelector('#agent-dialog').showModal(); return; }
    if (action === 'new-workspace') { openWorkspaceDialog(); return; }
    if (action === 'retry') { await render(activePage); return; }
    if (action === 'switch-workspace') {
      const select = document.querySelector('#wt-workspace'); select.value = button.dataset.workspace; select.dispatchEvent(new Event('change')); await render(activePage); return;
    }
    if (action === 'revoke-agent') {
      if (!await confirm('Disable this agent?', 'The agent will no longer be eligible for runtime authorization. Existing audit records remain.', 'Disable agent')) return;
      try { await api(workspaceApi(`/agents/${encodeURIComponent(button.dataset.agent)}/revoke`), { method: 'POST' }); wt.notify('Agent disabled.'); await render('agents'); }
      catch (error) { wt.notify(error.message, 'error'); }
      return;
    }
    if (action === 'revoke-task') {
      if (!await confirm('Revoke this task?', 'New actions using this task will fail authorization. Existing audit records remain.', 'Revoke task')) return;
      try { await api(workspaceApi(`/tasks/${encodeURIComponent(button.dataset.task)}/revoke`), { method: 'POST' }); wt.notify('Task authority revoked.'); await render('tasks'); }
      catch (error) { wt.notify(error.message, 'error'); }
      return;
    }
    if (action === 'remove-member') {
      if (!await confirm('Remove this member?', 'They will lose access to this workspace. This change will be audited.', 'Remove member')) return;
      try { await api(workspaceApi(`/members/${encodeURIComponent(button.dataset.user)}`), { method: 'DELETE' }); wt.notify('Member removed.'); await render('workspaces'); }
      catch (error) { wt.notify(error.message, 'error'); }
      return;
    }
    if (action === 'revoke-credential') {
      if (!await confirm('Revoke this credential?', 'The agent will receive HTTP 401 on subsequent requests. This action is immediate.', 'Revoke credential')) return;
      try { await api(workspaceApi(`/agents/${encodeURIComponent(button.dataset.agent)}/tasks/${encodeURIComponent(button.dataset.task)}/credentials/${encodeURIComponent(button.dataset.credential)}/revoke`), { method: 'POST' }); wt.notify('Credential revoked.'); await render('credentials'); }
      catch (error) { wt.notify(error.message, 'error'); }
      return;
    }
    if (action === 'approve-review') { await decideReview(button.dataset.reviewId, 'approve'); return; }
    if (action === 'reject-review') { await decideReview(button.dataset.reviewId, 'reject'); return; }
  });

  document.addEventListener('click', event => {
    const link = event.target.closest('.app-nav [data-route]');
    if (link && location.hash === link.getAttribute('href')) render(link.dataset.route);
    if (!event.target.closest('.topbar-actions')) {
      document.querySelector('#profile-menu').hidden = true;
      document.querySelector('#profile-trigger').setAttribute('aria-expanded', 'false');
    }
  });
  window.addEventListener('watchtower:workspace-changed', () => render(activePage));
  window.watchtowerRender = render;
})();
