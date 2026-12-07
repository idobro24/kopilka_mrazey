'use strict';

const KEY = 'kopilka.v1';
const ROUNDS = 600000;
const $ = id => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();
const random = n => crypto.getRandomValues(new Uint8Array(n));
const b64 = bytes => {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
};
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const dateNow = () => {
  const t = new Date();
  return [t.getFullYear(), t.getMonth() + 1, t.getDate()].map(x => String(x).padStart(2, '0')).join('-');
};
const ruDate = d => /^\d{4}-\d{2}-\d{2}$/.test(d) ? d.split('-').reverse().join('.') : d;
const trim = (f, name) => String(f.get(name) || '').trim();
const norm = s => s.normalize('NFC').toLocaleLowerCase('ru').replace(/\s+/g, ' ').trim();

let notes = null, aes = null, salt = null, savedRaw = null, timer = null, busy = false;
let lastActive = 0;
const LOCK_AFTER = 5 * 60 * 1000;

function status(text, error = false) {
  $('status').textContent = text;
  $('status').dataset.error = String(error);
}

function node(tag, text, cls) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (cls) el.className = cls;
  return el;
}

function button(text, fn, cls = 'quiet') {
  const el = node('button', text, cls);
  el.type = 'button';
  el.addEventListener('click', fn);
  return el;
}

async function makeKey(pass, useSalt) {
  const material = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: useSalt, iterations: ROUNDS },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );
}

async function seal(value, key, useSalt) {
  const iv = random(12);
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(value)));
  return JSON.stringify({ v: 1, salt: b64(useSalt), iv: b64(iv), data: b64(data) });
}

function parseEnvelope(raw) {
  if (raw.length > 5 * 1024 * 1024) throw new Error('Слишком большая копия.');
  const e = JSON.parse(raw);
  if (e?.v !== 1 || !['salt', 'iv', 'data'].every(k => typeof e[k] === 'string')) throw new Error('Неверный формат копии.');
  const useSalt = unb64(e.salt), iv = unb64(e.iv), data = unb64(e.data);
  if (useSalt.length !== 16 || iv.length !== 12 || data.length < 16) throw new Error('Неверный формат копии.');
  return { useSalt, iv, data };
}

function validateEntries(value) {
  const stringFields = ['id', 'person', 'date', 'story', 'feeling', 'request', 'after', 'due'];
  const followFields = ['date', 'impact', 'change', 'revision'];
  const date = d => /^\d{4}-\d{2}-\d{2}$/.test(d);
  const valid = Array.isArray(value) && value.every(n =>
    n && stringFields.every(k => typeof n[k] === 'string') && date(n.date) &&
    (!n.due || date(n.due)) && Array.isArray(n.tags) && n.tags.every(t => typeof t === 'string') &&
    Array.isArray(n.follow) && n.follow.every(f => f && followFields.every(k => typeof f[k] === 'string') && date(f.date))
  );
  if (!valid || new Set(value.map(n => n.id)).size !== value.length) throw new Error('Неверный формат записей.');
  return value;
}

async function unseal(raw, pass) {
  const e = parseEnvelope(raw);
  const key = await makeKey(pass, e.useSalt);
  const bytes = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: e.iv }, key, e.data);
  return { notes: validateEntries(JSON.parse(dec.decode(bytes))), aes: key, salt: e.useSalt };
}

function changedElsewhere() {
  return localStorage.getItem(KEY) !== savedRaw;
}

async function persist(next) {
  if (busy || !aes) return false;
  busy = true;
  try {
    const raw = await seal(next, aes, salt);
    if (!aes || changedElsewhere()) throw new Error('Данные изменились в другой вкладке. Открой дневник заново.');
    localStorage.setItem(KEY, raw);
    savedRaw = raw;
    notes = next;
    return true;
  } catch (e) {
    status('Не удалось сохранить. ' + (e.name === 'QuotaExceededError' ? 'В браузере закончилось место.' : e.message), true);
    return false;
  } finally {
    busy = false;
  }
}

function gateView() {
  const fresh = localStorage.getItem(KEY) === null;
  $('gate-title').textContent = fresh ? 'Создать дневник' : 'Открыть дневник';
  $('gate-hint').textContent = fresh
    ? 'Придумай длинный пароль (от 12 символов). Восстановить забытый пароль нельзя.'
    : 'Введи пароль. Он не хранится в браузере.';
  $('confirm-label').hidden = !fresh;
  $('confirm-password').required = fresh;
  $('unlock').textContent = fresh ? 'Создать' : 'Открыть';
  $('password').autocomplete = fresh ? 'new-password' : 'current-password';
  $('confirm-password').autocomplete = 'new-password';
}

function lock(message = 'Дневник закрыт.') {
  clearAnalysis();
  aes = null; notes = null; salt = null; savedRaw = null;
  clearTimeout(timer);
  $('entry-form').reset();
  $('unlock-form').reset();
  $('restore-form').reset();
  $('list').replaceChildren(); $('person').replaceChildren();
  $('summary').replaceChildren(); $('due').replaceChildren();
  $('composer').hidden = true; $('summary').hidden = true;
  $('patterns').setAttribute('aria-expanded', 'false');
  $('diary').hidden = true; $('gate').hidden = false; $('restore-area').hidden = false;
  gateView(); status(message); $('password').focus();
}

function touch() {
  if (!aes) return;
  lastActive = Date.now();
  clearTimeout(timer);
  timer = setTimeout(() => lock('Дневник закрыт после паузы.'), LOCK_AFTER);
}

function unlocked(state, raw) {
  ({ notes, aes, salt } = state);
  savedRaw = raw;
  $('unlock-form').reset();
  $('gate').hidden = true; $('restore-area').hidden = true; $('diary').hidden = false;
  touch();
  render();
  $('new').focus();
}

$('unlock-form').addEventListener('submit', async ev => {
  ev.preventDefault();
  if (busy) return;
  const pass = $('password').value;
  const raw = localStorage.getItem(KEY);
  if (raw === null && (pass.length < 12 || pass !== $('confirm-password').value)) {
    status('Нужно минимум 12 символов. Оба поля должны совпадать.', true);
    return;
  }
  busy = true;
  $('unlock').disabled = true;
  try {
    status('Открываю…');
    if (raw !== null) {
      const state = await unseal(raw, pass);
      if (localStorage.getItem(KEY) !== raw) throw new Error();
      unlocked(state, raw);
      status('');
    } else {
      const useSalt = random(16), key = await makeKey(pass, useSalt);
      const sealed = await seal([], key, useSalt);
      if (localStorage.getItem(KEY) !== null) throw new Error();
      localStorage.setItem(KEY, sealed);
      unlocked({ notes: [], aes: key, salt: useSalt }, sealed);
      status('Дневник создан. Сделай резервную копию после первых записей.');
    }
  } catch {
    status('Не удалось открыть дневник. Проверь пароль и доступность хранилища браузера.', true);
  } finally {
    busy = false;
    $('unlock').disabled = false;
  }
});

function addField(host, label, value) {
  if (!value) return;
  const p = node('p', undefined, 'copy');
  p.append(node('strong', label + ' '), document.createTextNode(value));
  host.append(p);
}

function render() {
  if (!notes) return;
  const select = $('person'), old = select.value;
  const names = new Map();
  for (const n of notes) names.set(norm(n.person), n.person);
  const people = [...names.entries()].sort((a,b) => a[1].localeCompare(b[1], 'ru'));
  select.replaceChildren(new Option('Все', ''), ...people.map(([key, name]) => new Option(name, key)));
  if (people.some(([key]) => key === old)) select.value = old;
  const visible = notes.filter(n => !select.value || norm(n.person) === select.value);
  const due = notes.filter(n => n.due && n.due <= dateNow()).sort((a,b) => a.due.localeCompare(b.due));
  $('due').hidden = !due.length;
  $('due').replaceChildren();
  if (due.length) {
    $('due').append(node('h2', 'Вернуться к записи'));
    for (const n of due) {
      $('due').append(button(n.person + ' · ' + ruDate(n.date), () => {
        select.value = '';
        render();
        const card = $(n.id);
        if (card) {
          card.querySelector('details').open = true;
          card.scrollIntoView({ block: 'start' });
          card.querySelector('summary').focus({ preventScroll: true });
        }
      }));
    }
  }
  $('list').replaceChildren();
  if (!visible.length) $('list').append(node('p', 'Здесь пока нет записей.', 'meta'));
  for (const n of [...visible].sort((a,b) => b.date.localeCompare(a.date))) $('list').append(cardFor(n));
  if (!$('summary').hidden) renderSummary(visible);
}

function cardFor(n) {
  const card = node('article');
  card.id = n.id;
  card.append(node('h3', n.person), node('p', ruDate(n.date), 'meta'));
  addField(card, 'Что произошло:', n.story);
  addField(card, 'Что я почувствовала:', n.feeling);
  addField(card, 'О чём я попросила:', n.request);
  addField(card, 'Что произошло дальше:', n.after);
  if (n.tags.length) {
    const tags = node('p');
    for (const t of n.tags) tags.append(node('span', t, 'tag'));
    card.append(tags);
  }
  if (n.due) card.append(node('p', 'Вернуться: ' + ruDate(n.due), 'meta'));
  for (const f of n.follow) {
    const part = node('section', undefined, 'panel');
    part.append(node('h3', 'Возврат · ' + ruDate(f.date)));
    addField(part, 'Сейчас задевает:', f.impact ? f.impact + ' из 5' : '');
    addField(part, 'Что изменилось:', f.change);
    addField(part, 'Что я думаю сейчас:', f.revision);
    card.append(part);
  }
  const details = node('details');
  details.append(node('summary', 'Что было после?'));
  const form = node('form');
  const fields = [
    ['impact','Насколько это задевает сейчас? (0–5)','number'],
    ['change','Что изменилось в поведении человека?','area'],
    ['revision','Что я думаю об этом сейчас?','area'],
    ['due','Следующий возврат (необязательно)','date']
  ];
  for (const [name, title, type] of fields) {
    const label = node('label', title), field = node(type === 'area' ? 'textarea' : 'input');
    field.name = name;
    if (type === 'area') { field.rows = 2; field.maxLength = 2000; }
    else field.type = type;
    if (type === 'number') { field.min = 0; field.max = 5; field.step = 1; }
    label.append(field); form.append(label);
  }
  const submit = node('button', 'Добавить к истории'); submit.type = 'submit'; form.append(submit);
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const f = new FormData(form);
    const impact = trim(f,'impact'), change = trim(f,'change'), revision = trim(f,'revision'), due = trim(f,'due');
    if (!impact && !change && !revision && due === n.due) return status('Добавь наблюдение или измени дату возврата.', true);
    const follow = [...n.follow];
    if (impact || change || revision) follow.push({ date: dateNow(), impact, change, revision });
    if (await persist(notes.map(x => x.id === n.id ? { ...x, due, follow } : x))) {
      render();
      status('История обновлена. Исходная запись не изменилась.');
      $(n.id)?.querySelector('summary').focus();
    }
  });
  details.append(form); card.append(details);
  if (n.due) card.append(button('Снять дату возврата', async () => {
    if (await persist(notes.map(x => x.id === n.id ? { ...x, due: '' } : x))) { render(); status('Дата возврата снята.'); }
  }));
  card.append(button('Удалить запись', async () => {
    if (!confirm('Удалить эту запись и все её дополнения? Отменить удаление нельзя.')) return;
    if (await persist(notes.filter(x => x.id !== n.id))) { render(); status('Запись удалена.'); }
  }, 'danger'));
  return card;
}

function renderSummary(visible) {
  const host = $('summary');
  host.replaceChildren(node('h2', 'Что повторяется?'), node('p','Совпадения по твоим меткам. Это не диагноз и не оценка намерений.'));
  const groups = new Map();
  for (const n of visible) for (const tag of n.tags) {
    const key = JSON.stringify([norm(n.person),norm(tag)]);
    if (!groups.has(key)) groups.set(key, { name: n.person, tag, items: [] });
    groups.get(key).items.push(n);
  }
  const matches = [...groups.values()].filter(g => g.items.length >= 2).sort((a,b) => b.items.length-a.items.length);
  if (!matches.length) host.append(node('p','Для одного человека пока нет меток, которые повторяются в нескольких записях.'));
  for (const g of matches) {
    host.append(node('h3', g.name + ': ' + g.tag + ' · ' + g.items.length));
    const ul = node('ul');
    for (const n of g.items) {
      const li = node('li');
      const a = node('a', ruDate(n.date) + ' — ' + n.story.slice(0, 70) + (n.story.length > 70 ? '…' : ''));
      a.href = '#' + n.id;
      li.append(a); ul.append(li);
    }
    host.append(ul);
  }
  host.append(node('p','Вопрос для себя: что человек сделал иначе в следующий раз?'));
}

const PRESET_TAGS = Object.freeze([
  'Не услышали просьбу', 'Обесценивание', 'Оскорбление',
  'Давление', 'Нарушение договорённости', 'Пауза',
  'Извинение', 'Что-то изменилось'
]);
const selectedTags = new Set();

function mergeTags(selected, custom) {
  const tags = new Map();
  for (const raw of [...selected, ...custom.split(',')]) {
    const tag = raw.trim(), key = norm(tag);
    if (key && !tags.has(key)) tags.set(key, tag);
  }
  return [...tags.values()];
}

function setupTagPicker() {
  const form = $('entry-form');
  const input = form.elements.namedItem('tags');
  const label = input.parentElement;
  const group = node('div');
  group.setAttribute('role', 'group');
  group.setAttribute('aria-labelledby', 'tag-picker-title');

  const title = node('strong', 'Как это назвать для тебя?');
  title.id = 'tag-picker-title';
  const hint = node('p', 'Выбери одну или несколько меток либо пропусти этот шаг.', 'meta');
  const choices = node('div', undefined, 'toolbar');
  const switches = new Map();
  function update() {
    for (const [tag, el] of switches) {
      const on = selectedTags.has(tag);
      el.setAttribute('aria-pressed', String(on));
      el.classList.toggle('quiet', !on);
    }
  }
  for (const tag of PRESET_TAGS) {
    const el = button(tag, () => {
      if (selectedTags.has(tag)) selectedTags.delete(tag);
      else selectedTags.add(tag);
      update();
    });
    switches.set(tag, el);
    choices.append(el);
  }
  label.firstChild.textContent = 'Свои метки';
  input.placeholder = 'Можно несколько, через запятую';
  label.before(group);
  group.append(title, hint, choices, label);
  form.addEventListener('reset', () => {
    selectedTags.clear();
    update();
  });
  update();
}

setupTagPicker();


$('entry-form').addEventListener('submit', async ev => {
  ev.preventDefault();
  const f = new FormData(ev.currentTarget), person = trim(f,'person'), story = trim(f,'story');
  if (!person || !story) return status('Заполни «Кто» и «Что произошло».', true);
  const tags = mergeTags(selectedTags, trim(f, 'tags'));
  const n = { id: 'entry-' + crypto.randomUUID(), person, story, date: trim(f,'date'), feeling: trim(f,'feeling'),
    request: trim(f,'request'), after: trim(f,'after'), due: trim(f,'due'), tags, follow: [] };
  if (await persist([n, ...notes])) {
    $('entry-form').reset(); $('composer').hidden = true;
    $('person').value = ''; render(); status('Запись сохранена.');
  }
});
$('new').onclick = () => {
  $('composer').hidden = false;
  if (!$('entry-form').elements.namedItem('date').value) $('entry-form').elements.namedItem('date').value = dateNow();
  $('entry-form').elements.namedItem('person').focus();
};
$('cancel').onclick = () => { $('entry-form').reset(); $('composer').hidden = true; $('new').focus(); };
$('person').onchange = () => { clearAnalysis(); render(); };
$('patterns').onclick = () => {
  $('summary').hidden = !$('summary').hidden;
  $('patterns').setAttribute('aria-expanded', String(!$('summary').hidden));
  render();
};
$('lock').onclick = () => lock();
$('export').onclick = () => {
  const href = URL.createObjectURL(new Blob([savedRaw], { type:'application/json' }));
  const a = node('a'); a.href = href; a.download = 'kopilka-backup-' + dateNow() + '.json';
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(href), 2000);
  status('Копия зашифрована. Сохрани её отдельно от пароля и репозитория.');
};
$('restore-form').onsubmit = async ev => {
  ev.preventDefault();
  const file = $('backup').files?.[0];
  if (!file || busy) return;
  busy = true;
  try {
    if (file.size > 5 * 1024 * 1024) throw new Error('Копия превышает 5 МБ.');
    const raw = await file.text();
    parseEnvelope(raw);
    const pass = $('backup-password').value;
    await unseal(raw, pass);
    if (localStorage.getItem(KEY) !== null && !confirm('Заменить записи в этом браузере содержимым копии? Это нельзя отменить.')) return;
    localStorage.setItem(KEY, raw);
    lock('Копия восстановлена. Введи её пароль, чтобы открыть дневник.');
  } catch {
    status('Копия не восстановлена. Проверь формат файла и пароль.', true);
  } finally {
    $('backup-password').value = ''; busy = false;
  }
};

let analysisAbort = null;
const analysisMsg = text => { $('analysis-status').textContent = text; };

function clearAnalysis() {
  analysisAbort?.abort();
  analysisAbort = null;
  $('analysis').hidden = true;
  $('analysis-toggle').setAttribute('aria-expanded', 'false');
  $('analysis-choices').replaceChildren();
  $('analysis-pick').hidden = false;
  $('analysis-send').reset();
  $('analysis-send').hidden = true;
  $('analysis-output').textContent = '';
  $('analysis-result').hidden = true;
  $('analysis-submit').disabled = false;
  analysisMsg('');
}

function makeAnalysisDraft(entries) {
  return entries.map((n,i) => {
    const fields = [
      ['Что произошло', n.story], ['Что я почувствовала', n.feeling],
      ['О чём попросила', n.request], ['Что было дальше', n.after],
      ['Мои метки', n.tags.join(', ')]
    ];
    const details = fields.filter(([,v]) => v).map(([key,v]) => key + ': ' + v);
    const follow = n.follow.map((f,j) => [
      'Последующий взгляд ' + (j+1),
      f.impact ? 'Задевает: ' + f.impact + ' из 5' : '',
      f.change ? 'Что изменилось: ' + f.change : '',
      f.revision ? 'Что думаю сейчас: ' + f.revision : ''
    ].filter(Boolean).join('\n'));
    return ['Эпизод ' + (i+1), ...details, ...follow].join('\n');
  }).join('\n\n');
}

$('analysis-toggle').onclick = () => {
  if (!$('analysis').hidden) { clearAnalysis(); return; }
  const chosenPerson = $('person').value;
  const visible = notes.filter(n => !chosenPerson || norm(n.person) === chosenPerson);
  const host = $('analysis-choices');
  for (const n of visible) {
    const label = node('label', undefined, 'check');
    const box = node('input'); box.type = 'checkbox'; box.name = 'episode'; box.value = n.id;
    const sample = n.story.replace(/\s+/g, ' ').slice(0, 80);
    label.append(box, node('span', n.person + ' · ' + ruDate(n.date) + ' · ' + sample));
    host.append(label);
  }
  if (!visible.length) host.append(node('p','Сначала нужна хотя бы одна запись.'));
  $('analysis').hidden = false;
  $('analysis-toggle').setAttribute('aria-expanded','true');
};

$('analysis-pick').onsubmit = ev => {
  ev.preventDefault();
  const ids = new Set(new FormData(ev.currentTarget).getAll('episode'));
  if (ids.size < 1 || ids.size > 5) return analysisMsg('Выбери от одного до пяти эпизодов.');
  analysisAbort?.abort(); analysisAbort = null;
  $('analysis-submit').disabled = false;
  $('analysis-output').textContent = ''; $('analysis-result').hidden = true;
  $('analysis-send').reset();
  $('analysis-text').value = makeAnalysisDraft(notes.filter(n => ids.has(n.id)));
  $('analysis-send').hidden = false;
  const tooLong = $('analysis-text').value.length > 16000;
  analysisMsg(tooLong ? 'Текст слишком длинный. Сократи его до 16 000 символов.' : 'Проверь текст. Пока ничего не отправлено.');
  $('analysis-text').focus();
};
$('analysis-choices').onchange = () => {
  analysisAbort?.abort(); analysisAbort = null;
  $('analysis-submit').disabled = false;
  $('analysis-send').reset(); $('analysis-send').hidden = true;
  $('analysis-output').textContent = ''; $('analysis-result').hidden = true;
  analysisMsg('');
};
$('analysis-text').oninput = () => { $('analysis-consent').checked = false; };
$('analysis-send').onsubmit = async ev => {
  ev.preventDefault();
  if (!aes || analysisAbort || !$('analysis-consent').checked) return;
  const text = $('analysis-text').value;
  if (!text.trim() || text.length > 16000) return analysisMsg('Нужен непустой текст до 16 000 символов.');
  const ctrl = new AbortController();
  analysisAbort = ctrl;
  $('analysis-submit').disabled = true;
  $('analysis-consent').checked = false;
  $('analysis-output').textContent = ''; $('analysis-result').hidden = true;
  analysisMsg('Анализирую выбранный текст…');
  try {
    const response = await fetch('/api/analyze', {
      method: 'POST', referrerPolicy: 'same-origin', headers: {'Content-Type': 'application/json'}, signal: ctrl.signal,
      body: JSON.stringify({ text })
    });
    const data = await response.json().catch(() => null);
    if (analysisAbort !== ctrl || !aes) return;
    if (!response.ok || typeof data?.answer !== 'string') {
      analysisMsg(data?.error || 'ИИ не подключён к этой версии сайта. Дневник по-прежнему доступен.');
      return;
    }
    $('analysis-output').textContent = data.answer;
    $('analysis-result').hidden = false;
    analysisMsg('');
  } catch {
    if (analysisAbort === ctrl) analysisMsg('Не удалось получить анализ. Проверь подключение к серверу.');
  } finally {
    if (analysisAbort === ctrl) {
      analysisAbort = null;
      $('analysis-submit').disabled = false;
    }
  }
};

for (const event of ['pointerdown','keydown']) addEventListener(event, touch);
document.addEventListener('visibilitychange', () => {
  if (aes && !document.hidden && Date.now() - lastActive >= LOCK_AFTER) lock('Дневник закрыт после паузы.');
});
addEventListener('storage', e => {
  if (e.key === KEY || e.key === null) lock('Данные изменились в другой вкладке. Открой дневник заново.');
});
try {
  if (!isSecureContext || !globalThis.crypto?.subtle || !crypto.randomUUID) throw new Error();
  gateView();
} catch {
  $('unlock-form').hidden = true; $('restore-area').hidden = true;
  status('Открой приложение по HTTPS или через http://localhost в обычном браузере.', true);
}
