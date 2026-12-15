(() => {
  // Request a project: a dropdown of the user's GitLab groups (filled on load, searched as they type, like the
  // project picker on Analyze commit) and a preview of the project's address.
  const form = document.getElementById('request-form');
  if (!form) return;
  const $ = id => document.getElementById(id);
  const input = $('req-group-input'), list = $('req-groups'), msg = $('req-group-msg'), groupId = $('req-group-id');
  const PER_PAGE = 100;  // gitlab_client.GROUPS_PER_PAGE
  let items = [], groupPath = groupId.value ? input.value.trim() : '', lastSearch = null;

  // Same rules as project_requests.slugify on the server.
  function slugify(name) {
    let s = name.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/[._-]{2,}/g, m => m[0]);
    s = s.replace(/^[._-]+|[._-]+$/g, '');
    while (/\.(git|atom)$/.test(s)) s = s.replace(/\.(git|atom)$/, '').replace(/[._-]+$/, '');
    return s.slice(0, 255);
  }
  function preview() {
    $('req-path').textContent = `${groupPath || '<group>'}/${slugify($('req-name').value) || '…'}`;
  }

  function openList(open) { list.hidden = !open; input.setAttribute('aria-expanded', String(open)); }

  async function load(search = '', show = true) {
    if (search === lastSearch && items.length) { if (show) openList(true); return; }
    lastSearch = search;
    list.innerHTML = '<li class="muted">Loading your groups…</li>';
    if (show) openList(true);
    try {
      items = await api(`/api/project-requests/groups?search=${encodeURIComponent(search)}`);
      if (search !== lastSearch) return;  // a newer search is on its way
      if (!items.length) {
        list.innerHTML = `<li class="muted">${search ? 'No groups match.' : 'No groups found.'} Only groups where you are Developer or higher are listed.</li>`;
        return;
      }
      list.innerHTML = items.map((g, i) => `<li role="option" id="go-${i}" data-i="${i}" aria-selected="${String(g.id) === groupId.value || (!groupId.value && i === 0)}">
        <span class="name">${esc(g.path)}</span>${g.name && g.name !== g.path ? `<span class="sub">${esc(g.name)}</span>` : ''}</li>`).join('')
        + (items.length >= PER_PAGE ? '<li class="muted">Type to search for more groups.</li>' : '');
    } catch (e) { items = []; lastSearch = null; list.innerHTML = `<li class="error">${esc(e.message)}</li>`; }
  }

  function choose(g) {
    groupId.value = g.id;
    groupPath = input.value = g.path;
    openList(false);
    msg.textContent = `The project goes in ${g.path}.`;
    preview();
  }

  const showList = () => load(groupId.value ? '' : input.value.trim());
  input.addEventListener('focus', showList);
  input.addEventListener('click', () => { if (list.hidden) showList(); });  // reopen after Escape or a pick
  const searchSoon = debounce(() => load(input.value.trim()));
  input.addEventListener('input', () => {
    groupId.value = ''; groupPath = ''; preview();
    searchSoon();
  });
  input.addEventListener('keydown', e => {
    const opts = [...list.querySelectorAll('li[role=option]')];
    let i = opts.findIndex(o => o.getAttribute('aria-selected') === 'true');
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (list.hidden) { openList(true); return; }
      if (!opts.length) return;
      i = (i + (e.key === 'ArrowDown' ? 1 : -1) + opts.length) % opts.length;
      opts.forEach((o, k) => o.setAttribute('aria-selected', String(k === i)));
      opts[i].scrollIntoView({ block: 'nearest' }); input.setAttribute('aria-activedescendant', opts[i].id);
    } else if (e.key === 'Enter') {
      e.preventDefault();  // never submit the form from this field
      if (i >= 0 && !list.hidden) choose(items[opts[i].dataset.i]);
    } else if (e.key === 'Escape') { openList(false); }
  });
  list.addEventListener('mousedown', e => {  // mousedown: before the input loses focus
    const li = e.target.closest('li[role=option]');
    if (li) { e.preventDefault(); choose(items[li.dataset.i]); }
  });
  document.addEventListener('click', e => { if (!e.target.closest('#req-group-pick')) openList(false); });

  $('req-name').addEventListener('input', preview);
  form.addEventListener('submit', e => {
    if (!groupId.value) {
      e.preventDefault();
      msg.textContent = 'Choose the group or sub-group from the list first.';
      input.focus();
    }
  });
  preview();
  load('', false);  // fill the list straight away, so it opens instantly
})();

// Copy buttons next to the push steps.
document.addEventListener('click', async e => {
  const b = e.target.closest('[data-copy]');
  if (!b) return;
  const pre = document.getElementById(b.dataset.copy);
  try {
    await navigator.clipboard.writeText(pre.textContent);
    b.textContent = 'Copied';
  } catch (_) {  // the clipboard API needs HTTPS: select the text so Ctrl+C works
    const range = document.createRange();
    range.selectNodeContents(pre);
    getSelection().removeAllRanges(); getSelection().addRange(range);
    b.textContent = 'Press Ctrl+C';
  }
  setTimeout(() => { b.textContent = 'Copy'; }, 2000);
});
