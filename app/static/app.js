const $ = id => document.getElementById(id);
let me = null;
let tab = 'dashboard';
let cache = {};
let calOffset = 0;

const money = c =>
  new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).format((Number(c) || 0) / 100);

const datefmt = s =>
  s
    ? new Date(s).toLocaleString(undefined, {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
      })
    : 'Unscheduled';

const statuses = {
  jobs: ['scheduled', 'in_progress', 'completed', 'canceled'],
  estimates: ['draft', 'sent', 'accepted', 'declined'],
  invoices: ['draft', 'sent', 'paid', 'void'],
};

const SAFE_STATUS = new Set([
  'scheduled',
  'in_progress',
  'completed',
  'canceled',
  'draft',
  'sent',
  'accepted',
  'declined',
  'paid',
  'void',
  'owner',
  'dispatcher',
  'technician',
  'active',
  'inactive',
]);

const titleCase = s => String(s || '').replaceAll('_', ' ');

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  let pendingValue;
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'className') node.className = v;
    else if (k === 'textContent') node.textContent = String(v);
    else if (k === 'value') pendingValue = String(v);
    else if (k === 'selected') node.selected = Boolean(v);
    else if (k === 'checked') node.checked = Boolean(v);
    else if (k === 'dataset' && typeof v === 'object') {
      for (const [dk, dv] of Object.entries(v)) {
        if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
      }
    } else if (k.startsWith('on') && typeof v === 'function') {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (v === true) {
      node.setAttribute(k, '');
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    node.append(
      typeof child === 'string' || typeof child === 'number'
        ? document.createTextNode(String(child))
        : child
    );
  }
  if (pendingValue !== undefined) node.value = pendingValue;
  return node;
}

function getCookie(name) {
  const prefix = name + '=';
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      try {
        return decodeURIComponent(trimmed.slice(prefix.length));
      } catch {
        return '';
      }
    }
  }
  return '';
}

function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), 3600);
}

async function api(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const csrf = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) ? getCookie('ff_csrf') : '';
  const headers = {
    'Content-Type': 'application/json',
    ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
    ...(options.headers || {}),
  };
  let r;
  try {
    r = await fetch('/api' + url, { credentials: 'same-origin', ...options, headers });
  } catch {
    throw Error('Cannot reach server. Check your connection.');
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (r.status === 401 && me) {
      logout();
    }
    const detail =
      typeof data.detail === 'string'
        ? data.detail
        : Array.isArray(data.detail) && data.detail[0]?.msg
          ? data.detail[0].msg
          : JSON.stringify(data.detail || 'Request failed');
    throw Error(detail);
  }
  return data;
}

function authTab(t) {
  const reg = t === 'register';
  $('registerFields').hidden = !reg;
  $('signinTab').classList.toggle('active', !reg);
  $('signupTab').classList.toggle('active', reg);
  $('authTitle').textContent = reg ? 'Create your workspace' : 'Welcome back';
  $('authSub').textContent = reg ? 'Start running your operation in one place.' : 'Sign in to your workspace.';
  $('authSubmit').textContent = reg ? 'Create workspace →' : 'Sign in →';
  $('authForm').dataset.mode = t;
  $('authForm').elements.password.autocomplete = reg ? 'new-password' : 'current-password';
}

document.querySelectorAll('[data-auth-tab]').forEach(btn => {
  btn.addEventListener('click', () => authTab(btn.dataset.authTab));
});

$('modalCloseBtn').addEventListener('click', () => $('modal').close());
$('modalCancelBtn').addEventListener('click', () => $('modal').close());

$('authForm').addEventListener('submit', async e => {
  e.preventDefault();
  const f = new FormData(e.target);
  const mode = e.target.dataset.mode || 'login';
  try {
    await api('/' + mode, {
      method: 'POST',
      body: JSON.stringify(Object.fromEntries(f)),
    });
    await boot(false);
  } catch (err) {
    toast(err.message);
  }
});

function logout() {
  me = null;
  cache = {};
  localStorage.removeItem('fieldforge_token');
  $('content').replaceChildren();
  $('mobileNav').replaceChildren();
  $('authPage').hidden = false;
  $('workspace').hidden = true;
}

async function signOut() {
  const csrf = getCookie('ff_csrf');
  logout();
  try {
    const response = await fetch('/api/logout', {
      method: 'POST',
      keepalive: true,
      credentials: 'same-origin',
      headers: csrf ? { 'X-CSRF-Token': csrf } : {},
    });
    if (!response.ok && response.status !== 401) throw Error();
  } catch {
    toast('Signed out locally. Server sign-out could not be confirmed.');
  }
}

$('logoutBtn').addEventListener('click', signOut);
$('mobileLogout').addEventListener('click', signOut);

async function boot(silent = true) {
  try {
    me = await api('/me');
    $('authPage').hidden = true;
    $('workspace').hidden = false;
    $('companyName').textContent = me.company;
    $('userName').textContent = me.name;
    $('userRole').textContent = me.role;
    document.querySelectorAll('.manager-only').forEach(x => {
      x.hidden = me.role === 'technician';
    });
    document.querySelectorAll('.owner-only').forEach(x => {
      x.hidden = me.role !== 'owner';
    });
    const names = [
      ['dashboard', '▦', 'Overview'],
      ['jobs', '▤', 'Jobs'],
      ['calendar', '▦', 'Calendar'],
      ...(me.role === 'technician'
        ? []
        : [
            ['services', '⚙', 'Services'],
            ['customers', '♙', 'Clients'],
            ['estimates', '▧', 'Quotes'],
            ['invoices', '▤', 'Invoices'],
          ]),
      ...(me.role === 'owner' ? [['team', '♟', 'Team']] : []),
    ];
    $('mobileNav').replaceChildren(
      ...names.map(([t, i, n]) =>
        el('button', { type: 'button', dataset: { tab: t }, onClick: () => navigate(t) }, el('b', {}, i), n)
      )
    );
    document.querySelectorAll('[data-tab]').forEach(b => {
      b.onclick = () => navigate(b.dataset.tab);
    });
    await navigate('dashboard');
  } catch (e) {
    logout();
    if (!silent) toast(e.message);
  }
}

async function navigate(t) {
  tab = t;
  document.querySelectorAll('[data-tab]').forEach(b => b.classList.toggle('active', b.dataset.tab === t));
  const titles = {
    dashboard: ['Good to see you.', 'Here’s what’s happening across your business.'],
    jobs: ['Jobs & dispatch', 'Keep your team moving and every job on track.'],
    calendar: ['Dispatch calendar', 'See upcoming jobs at a glance.'],
    services: ['Service catalog', 'Save your most commonly performed services and prices.'],
    customers: ['Customers', 'Your customer directory, all in one place.'],
    estimates: ['Estimates', 'Create, send and track customer quotes.'],
    invoices: ['Invoices', 'Know what you’ve billed and what’s outstanding.'],
    team: ['Your crew', 'Manage the people delivering your service.'],
  };
  $('pageTitle').textContent = titles[t][0];
  $('pageSub').textContent = titles[t][1];
  $('breadcrumb').textContent = t.toUpperCase();
  $('content').replaceChildren(el('div', { className: 'panel muted', textContent: 'Loading workspace…' }));
  try {
    if (t === 'dashboard') await dashboard();
    if (t === 'jobs') await renderJobs();
    if (t === 'calendar') await renderCalendar();
    if (t === 'services') await renderServices();
    if (t === 'customers') await renderCustomers();
    if (t === 'estimates' || t === 'invoices') await renderDocs(t);
    if (t === 'team') await renderTeam();
  } catch (e) {
    $('content').replaceChildren(el('div', { className: 'panel', textContent: 'Unable to load this section.' }));
    toast(e.message);
  }
}

function table(headers, rows) {
  if (!rows.length) {
    return el(
      'div',
      { className: 'empty' },
      el('i', {}, '▤'),
      el('b', {}, 'Nothing here yet'),
      'Records will appear here once you add them.'
    );
  }
  return el(
    'div',
    { className: 'table-scroll' },
    el(
      'table',
      {},
      el('thead', {}, el('tr', {}, headers.map(h => el('th', {}, h)))),
      el('tbody', {}, rows)
    )
  );
}

function pill(v) {
  const key = String(v || '');
  const cls = SAFE_STATUS.has(key) ? `pill ${key}` : 'pill';
  return el('span', { className: cls, textContent: titleCase(key) });
}

function dropdownStatus(kind, id, status) {
  const options = (statuses[kind] || []).map(s =>
    el('option', { value: s, selected: status === s, textContent: titleCase(s) })
  );
  return el(
    'select',
    {
      'aria-label': 'Update status',
      value: status,
      onChange: e => updateStatus(kind, id, e.target.value),
    },
    options
  );
}

async function updateStatus(kind, id, status) {
  const path = kind === 'jobs' ? `/jobs/${id}/status` : `/documents/${kind}/${id}/status`;
  try {
    await api(path, { method: 'PATCH', body: JSON.stringify({ status }) });
    toast('Status updated');
    navigate(tab);
  } catch (e) {
    toast(e.message);
    navigate(tab);
  }
}

async function dashboard() {
  const [metrics, jobs] = await Promise.all([api('/overview'), api('/jobs')]);
  const tiles =
    me.role === 'technician'
      ? [
          ['Active jobs', metrics.active_jobs, 'Assigned to you'],
          ['Completed jobs', metrics.completed_jobs, 'Your completed work'],
        ]
      : [
          ['Total customers', metrics.customers, 'Customers in your workspace'],
          ['Active jobs', metrics.active_jobs, 'Scheduled & in progress'],
          ['Outstanding invoices', money(metrics.unpaid_cents), 'Marked as sent'],
          ['Paid invoices', money(metrics.paid_cents), 'Recorded as paid (manual)'],
        ];

  const activeJobs = jobs
    .filter(j => !['canceled', 'completed'].includes(j.status))
    .slice(0, 8)
    .map(j =>
      el(
        'tr',
        {},
        el('td', {}, el('strong', {}, j.title)),
        el('td', {}, j.customer_name),
        el('td', {}, datefmt(j.scheduled_at)),
        el('td', {}, pill(j.status))
      )
    );

  $('content').replaceChildren(
    el(
      'div',
      { className: 'metrics' },
      tiles.map(x => el('div', { className: 'metric' }, el('small', {}, x[0]), el('b', {}, x[1]), el('span', {}, x[2])))
    ),
    el(
      'div',
      { className: 'panel' },
      el(
        'div',
        { className: 'panel-head' },
        el('h2', {}, 'Upcoming & active jobs'),
        el('button', { type: 'button', className: 'outline', onClick: () => navigate('jobs') }, 'View jobs →')
      ),
      table(['Job', 'Customer', 'Schedule', 'Status'], activeJobs)
    )
  );
}

async function renderCustomers() {
  const data = await api('/customers');
  cache.customers = data;
  $('content').replaceChildren(
    el(
      'div',
      { className: 'panel' },
      el(
        'div',
        { className: 'section-header' },
        el('div', {}, el('h2', {}, 'Customer directory'), el('p', {}, `${data.length} customers`)),
        el('button', { type: 'button', className: 'primary', onClick: () => customerModal() }, '+ Add customer')
      ),
      el(
        'div',
        { className: 'toolbar' },
        el('input', {
          type: 'search',
          id: 'searchCustomer',
          placeholder: 'Search customers…',
          onInput: e => filterCustomers(e.target.value),
        })
      ),
      el('div', { id: 'customerTable' })
    )
  );
  filterCustomers('');
}

function filterCustomers(q) {
  const data = (cache.customers || []).filter(c =>
    [c.name, c.email, c.phone, c.address].join(' ').toLowerCase().includes(q.toLowerCase())
  );
  $('customerTable').replaceChildren(
    table(
      ['Customer', 'Phone', 'Address', 'Contact', ''],
      data.map(c =>
        el(
          'tr',
          {},
          el('td', {}, el('strong', {}, c.name)),
          el('td', {}, c.phone || '—'),
          el('td', {}, c.address || '—'),
          el('td', {}, c.email || '—'),
          el('td', {}, el('button', { type: 'button', className: 'btn-small', onClick: () => customerModal(c.id) }, 'Edit'))
        )
      )
    )
  );
}

function formField(name, label, type = 'text', val = '', required = false, extra = {}) {
  const inputAttrs = {
    name,
    type,
    value: val ?? '',
    required,
    ...(type === 'number' ? { min: '0', step: '0.01' } : {}),
    ...extra,
  };
  return el('label', {}, label, el('input', inputAttrs));
}

function selectField(name, label, options, value = '', required = true) {
  const optionNodes = options.map(o =>
    el('option', { value: o[0], selected: String(o[0]) === String(value), textContent: o[1] })
  );
  return el('label', {}, label, el('select', { name, required, value: String(value ?? '') }, optionNodes));
}

function textareaField(name, label, val = '') {
  return el('label', {}, label, el('textarea', { name, value: val ?? '' }));
}

function modal(title, fields, save) {
  $('modalTitle').textContent = title;
  $('modalFields').replaceChildren(...fields);
  $('modalForm').onsubmit = async e => {
    e.preventDefault();
    $('modalSave').disabled = true;
    try {
      await save(Object.fromEntries(new FormData(e.target)));
      $('modal').close();
      toast('Saved successfully');
      navigate(tab);
    } catch (err) {
      toast(err.message);
    } finally {
      $('modalSave').disabled = false;
    }
  };
  $('modal').showModal();
}

function customerModal(id) {
  const c = id ? (cache.customers || []).find(item => item.id === id) : null;
  modal(
    c ? 'Edit customer' : 'Add customer',
    [
      formField('name', 'Full name / business', 'text', c?.name, true),
      formField('email', 'Email', 'email', c?.email),
      formField('phone', 'Phone', 'tel', c?.phone),
      formField('address', 'Service address', 'text', c?.address),
      textareaField('notes', 'Notes', c?.notes),
    ],
    data => api('/customers' + (id ? '/' + id : ''), { method: id ? 'PUT' : 'POST', body: JSON.stringify(data) })
  );
}

async function renderJobs() {
  const [jobs, customers, staff] = await Promise.all([
    api('/jobs'),
    ...(me.role === 'technician' ? [] : [api('/customers'), api('/staff')]),
  ]);
  cache.jobs = jobs;
  if (me.role !== 'technician') {
    cache.customers = customers;
    cache.staff = staff;
  }

  const cards = jobs.length
    ? jobs.map(j => {
        const actions =
          me.role === 'technician'
            ? [
                dropdownStatus('jobs', j.id, j.status),
                el('button', { type: 'button', className: 'btn-small', onClick: () => openJobNotes(j.id) }, 'Notes'),
              ]
            : [
                el('button', { type: 'button', className: 'btn-small', onClick: () => openJobNotes(j.id) }, 'Notes'),
                el('button', { type: 'button', className: 'btn-small', onClick: () => jobModal(j.id) }, 'Edit'),
              ];
        return el(
          'article',
          { className: 'job-card' },
          el('div', { className: 'job-card-top' }, el('span', { className: 'tag' }, `JOB #${j.id}`), pill(j.status)),
          el('h3', {}, j.title),
          el('p', {}, el('strong', {}, j.customer_name)),
          el('p', {}, `◷ ${datefmt(j.scheduled_at)}`),
          el('p', {}, `⌖ ${j.customer_address || 'No address'}`),
          el('p', {}, `♟ ${j.staff_name || 'Unassigned'}`),
          el('footer', {}, el('strong', {}, money(j.price_cents)), el('div', { className: 'job-card-actions' }, actions))
        );
      })
    : [
        el(
          'div',
          { className: 'panel empty' },
          el('i', {}, '🗓'),
          el('b', {}, 'No jobs scheduled'),
          'Add your first service job to get started.'
        ),
      ];

  $('content').replaceChildren(
    el(
      'div',
      { className: 'section-header' },
      el('div', {}, el('h2', {}, 'Service board'), el('p', {}, `${jobs.length} jobs in your workspace`)),
      me.role === 'technician'
        ? null
        : el('button', { type: 'button', className: 'primary', onClick: () => jobModal() }, '+ Schedule job')
    ),
    el('div', { className: 'cards-grid' }, cards)
  );
}

function jobModal(id) {
  const j = id ? (cache.jobs || []).find(x => x.id === id) : null;
  const customers = cache.customers || [];
  const staff = cache.staff || [];
  if (!customers.length) {
    toast('Add a customer before scheduling a job');
    navigate('customers');
    return;
  }
  const opts = [['', 'Unassigned'], ...staff.map(s => [s.id, `${s.name} (${s.role})`])];
  modal(
    j ? 'Edit job' : 'Schedule job',
    [
      selectField(
        'customer_id',
        'Customer',
        customers.map(c => [c.id, c.name]),
        j?.customer_id
      ),
      formField('title', 'Job title', 'text', j?.title, true),
      textareaField('description', 'Description', j?.description),
      formField('scheduled_at', 'Date and time', 'datetime-local', j?.scheduled_at?.slice(0, 16) || ''),
      selectField('assigned_to', 'Assign technician', opts, j?.assigned_to || ''),
      formField('price', 'Job price ($)', 'number', j ? (j.price_cents / 100).toFixed(2) : '0'),
      selectField(
        'status',
        'Status',
        statuses.jobs.map(s => [s, titleCase(s)]),
        j?.status || 'scheduled'
      ),
    ],
    async data => {
      const payload = {
        ...data,
        customer_id: Number(data.customer_id),
        assigned_to: data.assigned_to ? Number(data.assigned_to) : null,
        scheduled_at: data.scheduled_at || null,
        price_cents: Math.round(Number(data.price || 0) * 100),
      };
      delete payload.price;
      return api('/jobs' + (id ? '/' + id : ''), { method: id ? 'PUT' : 'POST', body: JSON.stringify(payload) });
    }
  );
}

async function renderDocs(kind) {
  const [docs, customers, jobs] = await Promise.all([api('/documents/' + kind), api('/customers'), api('/jobs')]);
  cache[kind] = docs;
  cache.customers = customers;
  cache.jobs = jobs;
  const singular = kind === 'invoices' ? 'invoice' : 'estimate';
  $('content').replaceChildren(
    el(
      'div',
      { className: 'panel' },
      el(
        'div',
        { className: 'section-header' },
        el('div', {}, el('h2', {}, kind === 'invoices' ? 'Invoice ledger' : 'Quote pipeline'), el('p', {}, `${docs.length} ${kind}`)),
        el('button', { type: 'button', className: 'primary', onClick: () => docModal(kind) }, `+ New ${singular}`)
      ),
      table(
        ['#', 'Title', 'Customer', 'Amount', 'Status', 'Action'],
        docs.map(d =>
          el(
            'tr',
            {},
            el('td', {}, `#${d.id}`),
            el('td', {}, el('strong', {}, d.title)),
            el('td', {}, d.customer_name),
            el('td', {}, el('strong', {}, money(d.amount_cents))),
            el('td', {}, pill(d.status)),
            el(
              'td',
              {},
              dropdownStatus(kind, d.id, d.status),
              ' ',
              el('button', { type: 'button', className: 'btn-small', onClick: () => printDoc(kind, d.id) }, 'Print')
            )
          )
        )
      )
    ),
    el(
      'p',
      { className: 'helper' },
      'Status changes are manual. Marking an invoice “paid” does not charge a card or verify a bank payment.'
    )
  );
}

function docModal(kind) {
  const customers = cache.customers || [];
  if (!customers.length) {
    toast('Add a customer first');
    navigate('customers');
    return;
  }
  const jobs = [['', 'No linked job'], ...(cache.jobs || []).map(j => [j.id, `${j.title} — ${j.customer_name}`])];
  modal(
    kind === 'invoices' ? 'New invoice' : 'New estimate',
    [
      selectField(
        'customer_id',
        'Customer',
        customers.map(c => [c.id, c.name])
      ),
      selectField('job_id', 'Related job (optional)', jobs, '', false),
      formField('title', 'Title', 'text', '', true),
      textareaField('description', 'Line items / scope of work'),
      formField('amount', 'Total amount ($)', 'number', '0'),
      kind === 'invoices' ? formField('due_date', 'Due date', 'date') : null,
      el(
        'p',
        { className: 'helper' },
        'Amounts are entered in USD. Taxes and online payment collection are not automated in this MVP.'
      ),
    ].filter(Boolean),
    data => {
      const amount = Number(data.amount);
      if (!Number.isFinite(amount) || amount < 0) throw Error('Enter a valid amount');
      return api('/documents/' + kind, {
        method: 'POST',
        body: JSON.stringify({
          customer_id: Number(data.customer_id),
          job_id: data.job_id ? Number(data.job_id) : null,
          title: data.title,
          description: data.description,
          amount_cents: Math.round(amount * 100),
          due_date: data.due_date || null,
        }),
      });
    }
  );
}

function printDoc(kind, id) {
  const d = (cache[kind] || []).find(x => x.id === id);
  if (!d) return;
  const c = (cache.customers || []).find(x => x.id === d.customer_id);
  const w = window.open('', '_blank');
  if (!w) {
    toast('Allow pop-ups to print');
    return;
  }
  w.opener = null;
  const doc = w.document;
  doc.title = `${kind === 'invoices' ? 'Invoice' : 'Estimate'} #${d.id}`;
  const body = doc.body;
  body.replaceChildren();
  Object.assign(body.style, {
    fontFamily: 'Arial, sans-serif',
    fontSize: '16px',
    maxWidth: '760px',
    margin: '50px auto',
    lineHeight: '1.5',
  });
  const add = (tag, text, boldLabel) => {
    const node = doc.createElement(tag);
    if (boldLabel) {
      const b = doc.createElement('b');
      b.textContent = boldLabel;
      node.append(b, doc.createTextNode(' ' + text));
    } else {
      node.textContent = text;
    }
    body.appendChild(node);
    return node;
  };
  const addHr = () => {
    const hr = doc.createElement('hr');
    hr.style.border = '0';
    hr.style.borderTop = '1px solid #ddd';
    hr.style.margin = '30px 0';
    body.appendChild(hr);
  };
  add('h1', `${kind === 'invoices' ? 'INVOICE' : 'ESTIMATE'} #${d.id}`);
  add('h2', me?.company || '');
  addHr();
  add('p', c?.name || '', 'Bill to:');
  add('p', c?.address || '');
  add('p', c?.email || '');
  add('h3', d.title || '');
  add('p', d.description || '');
  addHr();
  add('h2', `Total: ${money(d.amount_cents)}`);
  add('p', `Status: ${d.status}`);
  if (d.due_date) add('p', `Due: ${d.due_date}`);
  add('p', 'Generated by FieldForge');
  w.focus();
  w.print();
}

async function renderTeam() {
  const staff = await api('/staff');
  $('content').replaceChildren(
    el(
      'div',
      { className: 'panel' },
      el(
        'div',
        { className: 'section-header' },
        el('div', {}, el('h2', {}, 'Team members'), el('p', {}, `${staff.length} members`)),
        el('button', { type: 'button', className: 'primary', onClick: () => staffModal() }, '+ Add team member')
      ),
      table(
        ['Name', 'Email', 'Role', 'Actions'],
        staff.map(s =>
          el(
            'tr',
            {},
            el('td', {}, el('strong', {}, s.name)),
            el('td', {}, s.email),
            el('td', {}, pill(s.role)),
            el(
              'td',
              {},
              s.role === 'owner'
                ? ''
                : el('div', { className: 'row-actions' },
                    el('button', { type: 'button', className: 'secondary', onClick: () => resetStaffPasswordModal(s) }, 'Reset password'),
                    el('button', { type: 'button', className: 'danger', onClick: () => deactivateStaff(s) }, 'Deactivate'))
            )
          )
        )
      )
    ),
    el(
      'p',
      { className: 'helper' },
      'New team members sign in with the initial password you set. Use unique passwords and share them securely.'
    )
  );
}

function staffModal() {
  modal(
    'Add team member',
    [
      formField('name', 'Full name', 'text', '', true),
      formField('email', 'Email address', 'email', '', true),
      formField('password', 'Temporary password (10+ characters)', 'password', '', true, { minlength: '10' }),
      selectField('role', 'Access level', [
        ['technician', 'Technician — assigned jobs only'],
        ['dispatcher', 'Dispatcher — customer and financial records'],
      ]),
    ],
    data => api('/staff', { method: 'POST', body: JSON.stringify(data) })
  );
}

function resetStaffPasswordModal(staffMember) {
  modal(
    `Reset password — ${staffMember.name}`,
    [
      formField('password', 'New temporary password (10+ characters)', 'password', '', true, { minlength: '10' }),
    ],
    data => api(`/staff/${staffMember.id}/password`, { method: 'PATCH', body: JSON.stringify(data) })
  );
}

async function deactivateStaff(staffMember) {
  if (!window.confirm(`Deactivate ${staffMember.name}? They will immediately lose account access.`)) {
    return;
  }
  await api(`/staff/${staffMember.id}`, { method: 'DELETE' });
  await renderTeam();
}

// V0.2: Calendar, reusable service catalog, and field job notes.
function monthDate(offset) {
  const d = new Date();
  return new Date(d.getFullYear(), d.getMonth() + offset, 1);
}

function dayKey(s) {
  return s ? String(s).slice(0, 10) : '';
}

async function renderCalendar() {
  const jobs = await api('/jobs');
  cache.jobs = jobs;
  const d = monthDate(calOffset);
  const y = d.getFullYear();
  const m = d.getMonth();
  const first = new Date(y, m, 1).getDay();
  const days = new Date(y, m + 1, 0).getDate();
  const byDay = {};
  for (const j of jobs) {
    const key = dayKey(j.scheduled_at);
    if (key) (byDay[key] ??= []).push(j);
  }
  const cells = [];
  for (let i = 0; i < first; i++) cells.push(el('div', { className: 'cal-day blank' }));
  for (let day = 1; day <= days; day++) {
    const key = `${y}-${String(m + 1).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
    const items = byDay[key] || [];
    cells.push(
      el(
        'div',
        { className: 'cal-day' },
        el('div', { className: 'cal-number' }, day),
        items.slice(0, 4).map(j =>
          el(
            'button',
            {
              type: 'button',
              className: 'cal-job',
              title: j.title,
              onClick: () => openJobNotes(j.id),
            },
            `${j.title} · ${j.customer_name}`
          )
        ),
        items.length > 4 ? el('small', {}, `+${items.length - 4} more`) : null
      )
    );
  }
  const unscheduled = jobs.filter(j => !j.scheduled_at && j.status !== 'canceled');
  const monthPrefix = `${y}-${String(m + 1).padStart(2, '0')}`;
  $('content').replaceChildren(
    el(
      'div',
      { className: 'panel' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          {},
          el('h2', {}, d.toLocaleDateString(undefined, { month: 'long', year: 'numeric' })),
          el('p', {}, `${jobs.filter(j => dayKey(j.scheduled_at).startsWith(monthPrefix)).length} jobs this month`)
        ),
        el(
          'div',
          { className: 'actions' },
          el('button', { type: 'button', className: 'outline', onClick: () => { calOffset--; renderCalendar(); } }, '← Previous'),
          el('button', { type: 'button', className: 'outline', onClick: () => { calOffset = 0; renderCalendar(); } }, 'Today'),
          el('button', { type: 'button', className: 'outline', onClick: () => { calOffset++; renderCalendar(); } }, 'Next →')
        )
      ),
      el(
        'div',
        { className: 'calendar-grid' },
        ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].map(n => el('div', { className: 'cal-weekday' }, n)),
        cells
      )
    ),
    el(
      'div',
      { className: 'panel' },
      el('h2', {}, 'Unscheduled jobs'),
      table(
        ['Job', 'Customer', 'Status'],
        unscheduled.map(j =>
          el(
            'tr',
            {},
            el('td', {}, el('button', { type: 'button', className: 'linkish', onClick: () => openJobNotes(j.id) }, j.title)),
            el('td', {}, j.customer_name),
            el('td', {}, pill(j.status))
          )
        )
      )
    )
  );
}

async function renderServices() {
  const data = await api('/services');
  cache.services = data;
  $('content').replaceChildren(
    el(
      'div',
      { className: 'panel' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          {},
          el('h2', {}, 'Services & flat-rate pricing'),
          el('p', {}, `${data.filter(x => x.active).length} active services`)
        ),
        el('button', { type: 'button', className: 'primary', onClick: () => serviceModal() }, '+ Add service')
      ),
      table(
        ['Service', 'Description', 'Price', 'Duration', 'Status', ''],
        data.map(x =>
          el(
            'tr',
            {},
            el('td', {}, el('strong', {}, x.name)),
            el('td', {}, x.description || '—'),
            el('td', {}, money(x.price_cents)),
            el('td', {}, `${x.duration_minutes} min`),
            el('td', {}, x.active ? pill('active') : pill('inactive')),
            el('td', {}, el('button', { type: 'button', className: 'btn-small', onClick: () => serviceModal(x.id) }, 'Edit'))
          )
        )
      )
    )
  );
}

function serviceModal(id) {
  const x = id ? (cache.services || []).find(s => s.id === id) : null;
  modal(
    x ? 'Edit service' : 'Add service',
    [
      formField('name', 'Service name', 'text', x?.name, true),
      textareaField('description', 'Scope / description', x?.description),
      formField('price', 'Default price ($)', 'number', x ? (x.price_cents / 100).toFixed(2) : '0'),
      formField('duration_minutes', 'Estimated duration (minutes)', 'number', x?.duration_minutes || 60, false, {
        min: '5',
        max: '1440',
        step: '1',
      }),
      selectField(
        'active',
        'Availability',
        [
          ['true', 'Active'],
          ['false', 'Inactive'],
        ],
        String(Boolean(x?.active ?? true))
      ),
    ],
    data =>
      api('/services' + (id ? '/' + id : ''), {
        method: id ? 'PUT' : 'POST',
        body: JSON.stringify({
          name: data.name,
          description: data.description,
          price_cents: Math.round(Number(data.price) * 100),
          duration_minutes: Number(data.duration_minutes),
          active: data.active === 'true',
        }),
      })
  );
}

async function openJobNotes(id) {
  const j = (cache.jobs || []).find(x => x.id === id);
  if (!j) {
    toast('Open the job board to view this job');
    return;
  }
  const notes = await api(`/jobs/${id}/notes`);
  const historyNode = el(
    'div',
    { className: 'note-history' },
    notes.length
      ? notes.map(n =>
          el(
            'div',
            { className: 'note' },
            el('b', {}, n.author),
            ' ',
            el('small', {}, datefmt(n.created_at)),
            el('p', {}, n.body)
          )
        )
      : el('p', { className: 'muted', textContent: 'No job notes yet.' })
  );
  modal(
    'Job notes & field updates',
    [
      el(
        'div',
        { className: 'note-context' },
        el('h3', {}, j.title),
        el('p', {}, `${j.customer_name} · ${datefmt(j.scheduled_at)}`),
        el('p', {}, j.description || 'No description yet')
      ),
      historyNode,
      textareaField('body', 'Add a job note'),
    ],
    async data => {
      if (!data.body.trim()) throw Error('Enter a note');
      await api(`/jobs/${id}/notes`, { method: 'POST', body: JSON.stringify({ body: data.body }) });
    }
  );
}

boot(true);
